"""Check fixture reuse without binding any of the integration test ports."""
import fcntl
import hashlib
import os
from pathlib import Path
import runpy
import select
import socket
import subprocess
import sys
import tempfile
from unittest.mock import Mock


script = Path(__file__).resolve().parent / "e2e/fixtures.sh"
processes = script.with_name("processes.sh")
binary = Path(sys.argv[1]).resolve()
exchange = runpy.run_path(str(script.with_name("tcp_echo.py")))["exchange"]
# Even a matching response cannot conceal a write error in the sender thread.
for error in [None, OSError("late write error")]:
    sock = Mock(spec=socket.socket)
    sock.sendall.side_effect = [None, None, error]
    sock.recv.side_effect = [b"\x05\x00", b"\x05\x00\x00\x01" + bytes(6), b"ab", b"c", b""]
    try:
        assert exchange(sock, 80, b"abc") is None
    except OSError as actual:
        assert actual is error
    else:
        assert error is None

check_port = runpy.run_path(str(script.with_name("preflight.py")))["check_port"]
for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
    with socket.socket(socket.AF_INET, kind) as busy:
        busy.bind(("127.0.0.1", 0))
        port = busy.getsockname()[1]
        if kind == socket.SOCK_STREAM:
            busy.listen()
        try:
            check_port(port, kind)
        except ValueError as error:
            assert str(port) in str(error)
        else:
            raise AssertionError(f"conflicting port {port} went undetected")
        assert not select.select([busy], [], [], 0)[0], "preflight sent traffic to a busy port"

# A helper can fail after preflight. Never accept the listener that won
# the race to bind the port once the intended helper has exited.
with socket.socket() as occupied:
    occupied.bind(("127.0.0.1", 0))
    occupied.listen()
    failed = subprocess.run([
        "bash", "-uc", 'source "$1"; false & pid=$!; wait "$pid"; wait_port "$2" "$pid"',
        "_", processes, str(occupied.getsockname()[1])
    ], timeout=3, capture_output=True)
    assert failed.returncode and b"exited before" in failed.stderr, failed
    assert not select.select([occupied], [], [], 0)[0]

with tempfile.TemporaryDirectory(prefix="e2e fixtures ") as directory:
    root = Path(directory)
    # Include a helper that ignores TERM. It self-expires even if cleanup breaks.
    result = subprocess.run(["bash", "-uc", """
source "$1"
exec 9<.
flock -n 9 || exit 2
bash -c 'trap "" TERM; echo ready >ready; exec sleep 8' &
pid=$!
while [[ ! -f ready ]]; do sleep 0.01; done
sleep 8 &
other=$!
cleanup && exit 3
if kill -0 "$pid" 2>/dev/null || kill -0 "$other" 2>/dev/null; then exit 4; fi
flock -n . true
""", "_", processes], cwd=root, capture_output=True, timeout=6)
    assert result.returncode == 0 and b"forcing shutdown" in result.stderr, result

    payload = root / "www/big.bin"
    checksum = root / "www/big.sha256"
    for size in [1, 3, 1]:
        subprocess.run([script, binary, str(size)], cwd=root, check=True)
        assert payload.stat().st_size == size * 1048576
        assert checksum.read_text().strip() == hashlib.sha256(payload.read_bytes()).hexdigest()
    (root / "key.pem").unlink()
    checksum.unlink()
    original = payload.read_bytes()
    subprocess.run([script, binary, "1"], cwd=root, check=True)
    assert payload.read_bytes() == original
    assert checksum.read_text().strip() == hashlib.sha256(original).hexdigest()
    assert (root / "key.pem").stat().st_mode & 0o077 == 0
    for invalid in ["-1", "0", "08", "1+1", "9999999999999999999999999"]:
        result = subprocess.run([script, binary, invalid], cwd=root, capture_output=True)
        assert result.returncode == 2 and b"BIG_MB" in result.stderr, invalid
    assert not list(root.glob(".fixtures-*"))
    # Replace free-space accounting and payload generation so these failure
    # cases use neither a large file nor an actual full filesystem.
    tools = root / "tools"
    tools.mkdir()
    env = dict(os.environ, PATH=f"{tools}:{os.environ['PATH']}")
    stat = tools / "stat"
    stat.write_text("""#!/bin/sh
if [ "$1" = -f ]; then echo '1 4096'; else exec /usr/bin/stat "$@"; fi
""")
    stat.chmod(0o700)
    head = tools / "head"
    head.write_text("#!/bin/sh\necho 'simulated write failure' >&2\nexit 1\n")
    head.chmod(0o700)
    # Reusing an existing payload does not need its size in spare space.
    subprocess.run([script, binary, "1"], cwd=root, env=env, check=True)
    keys = [root / name for name in ("key.pem", "cert.pem", "cover.key", "cover.pem", "x25519")]
    fixtures = {p: p.read_bytes() for p in [*keys, payload, checksum]}
    for message in (b"available", b"simulated write failure"):
        result = subprocess.run([script, binary, "2"], cwd=root, env=env, capture_output=True, timeout=5)
        assert result.returncode and message in result.stderr, result
        assert all(p.read_bytes() == original for p, original in fixtures.items())
        assert not list(root.glob(".fixtures-*"))
        stat.unlink(missing_ok=True)

    # A successful short read must not silently lower the transfer size.
    head.write_text("#!/bin/sh\nprintf 'short'\n")
    result = subprocess.run([script, binary, "2"], cwd=root, env=env, capture_output=True, timeout=5)
    assert result.returncode == 2 and b"2097152" in result.stderr, result
    assert all(p.read_bytes() == original for p, original in fixtures.items())

    marker = root / "keep"
    marker.write_bytes(b"keep")
    for path in [root / "cover/index.html", root / "www/small.txt"]:
        path.unlink()
        path.symlink_to(marker)
    subprocess.run([script, binary, "1"], cwd=root, check=True)
    assert marker.read_bytes() == b"keep"
    assert not (root / "cover/index.html").is_symlink()
    assert not (root / "www/small.txt").is_symlink()

    def rejected():
        key = (root / "key.pem").read_bytes()
        result = subprocess.run([script, binary, "1"], cwd=root, capture_output=True, timeout=3)
        assert result.returncode == 2 and b"preflight" in result.stderr, result
        assert (root / "key.pem").read_bytes() == key
        assert marker.read_bytes() == b"keep"

    (root / "www").rename(root / "other")
    (root / "www").symlink_to(root / "other")
    rejected()
    (root / "www").unlink()
    (root / "other").rename(root / "www")
    log = root / "server.log"
    for link in (os.symlink, os.link):
        link(marker, log)
        rejected()
        log.unlink()
    os.mkfifo(log)
    rejected()
    log.unlink()

    # A concurrent attempt must fail before rotating keys or opening any ports.
    key = (root / "key.pem").read_bytes()
    for option in ["NATIVE_ONLY", "EXPECT_KTLS"]:
        env = dict(os.environ, E2E_WORK=directory, BIN=str(binary), NATIVE_ONLY="1", EXPECT_KTLS="0")
        env[option] = "yes"
        result = subprocess.run([script.with_name("run.sh")], timeout=3, capture_output=True, env=env)
        assert result.returncode == 2 and option.encode() in result.stderr
        assert (root / "key.pem").read_bytes() == key
    lock = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX)
        busy = subprocess.run([script.with_name("run.sh")], timeout=3, capture_output=True,
                              env=dict(os.environ, E2E_WORK=directory, BIN=str(binary), NATIVE_ONLY="1"))
        assert busy.returncode == 2 and b"already in use" in busy.stderr
        assert (root / "key.pem").read_bytes() == key
    finally:
        os.close(lock)
print("Fixture reuse, identity regeneration, path safety and port checks passed.")
