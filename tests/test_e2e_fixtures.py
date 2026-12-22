"""Check fixture reuse without binding any of the integration test ports."""
import fcntl
import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tempfile


script = Path(__file__).resolve().parent / "e2e/fixtures.sh"
binary = Path(sys.argv[1]).resolve()
with tempfile.TemporaryDirectory(prefix="e2e fixtures ") as directory:
    root = Path(directory)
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
print("Download size, checksum, private key regeneration and invalid sizes passed.")
