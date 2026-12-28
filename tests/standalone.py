"""Run the single-file release in an empty directory with no helper programs on PATH."""
import contextlib
import hashlib
import http.server
import os
from pathlib import Path
import signal
import socket
import ssl
import subprocess
import sys
import tarfile
import tempfile
import threading
import time


@contextlib.contextmanager
def closed_pipe():
    read, write = os.pipe()
    os.close(read)
    with os.fdopen(write, "wb") as pipe:
        yield pipe


def check_closed_output(binary, client, config):
    # A downstream consumer exits early. Commands should report failure
    # without panicking, even in the release build with panic=abort.
    with closed_pipe() as pipe:
        for command in ([binary, "help"], [binary, "generate", "uuid"],
                        [binary, "check", "-c", config], [binary, "user", "-c", config, "list"],
                        [binary, "share", "-c", config, "test"], [client, "client", "--help"]):
            result = subprocess.run(command, stdout=pipe, stderr=subprocess.PIPE, timeout=5)
            assert result.returncode == 1 and result.stderr.startswith(b"error: writing stdout:"), result
        result = subprocess.run([binary, "invalid-command"], stderr=pipe, timeout=5)
        assert result.returncode == 1


def start(stack, *args, cwd, stderr=None, **env):
    proc = subprocess.Popen(args, cwd=cwd, stderr=stderr, env={"PATH": "", "HOME": str(cwd), **env})
    stack.callback(stop, proc)
    return proc


def free_ports(count):
    # Ask the OS for distinct ports, keeping every earlier allocation open.
    with contextlib.ExitStack() as stack:
        servers = [stack.enter_context(socket.create_server(("127.0.0.1", 0))) for _ in range(count)]
        return [server.getsockname()[1] for server in servers]


def stop(proc, sig=signal.SIGTERM):
    if proc.poll() is None:
        proc.send_signal(sig)
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)
            raise
    if proc.returncode:
        raise RuntimeError(f"{proc.args[0]} exited with {proc.returncode}")


def check_client_shutdown(client, port, sig):
    # Finish the greeting and leave a client task waiting on a SOCKS5 request.
    with socket.create_connection(("127.0.0.1", port), timeout=3) as pending:
        pending.sendall(b"\x05\x01\x00")
        with pending.makefile("rb") as reader:
            assert reader.read(2) == b"\x05\x00"
            stop(client, sig)
            with contextlib.suppress(ConnectionResetError):
                assert reader.read(1) == b""
    with socket.create_server(("127.0.0.1", port)):
        pass  # The client released its listener.


def wait_port(proc, port):
    for _ in range(100):
        if proc.poll() is not None:
            raise RuntimeError(f"process exited with {proc.returncode}")
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.05)
    raise TimeoutError(port)


class Origin(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"standalone round trip")


def check_socket_activation(binary, work, port, monitor):
    config = work / "config.toml"
    config.write_text(config.read_text().replace(f'listen = ["127.0.0.1:{port}"]',
                                                 f'listen = ["[::]:{monitor}"]'))
    # Hand consecutive fds starting at 3 to check/run, with systemd's PID guard.
    launcher = """
import fcntl, os, sys
fds = [int(s) for s in sys.argv[1].split(",") if s]
copies = [fcntl.fcntl(fd, fcntl.F_DUPFD_CLOEXEC, 3 + len(fds)) for fd in fds]
for fd in fds: os.close(fd)
for target, fd in enumerate(copies, 3): os.dup2(fd, target, inheritable=True)
os.environ["LISTEN_PID"] = str(os.getpid())
os.execv(sys.argv[2], sys.argv[2:])
"""
    def launch(sock, command, *others, count=None, **kwargs):
        fds = tuple(s.fileno() for s in (sock, *others) if s is not None)
        env = {"PATH": "", "HOME": str(work), "LISTEN_FDS": str(len(fds)) if count is None else count}
        args = [sys.executable, "-I", "-c", launcher, ",".join(map(str, fds)), binary, command, "-c", config]
        if command == "check":
            return subprocess.run(args, cwd=work, pass_fds=fds, env=env, timeout=10, **kwargs)
        return subprocess.Popen(args, cwd=work, pass_fds=fds, env=env, **kwargs)

    def rejected(sock, count, reason):
        proc = launch(sock, "check", count=count, stderr=subprocess.PIPE)
        assert proc.returncode == 1 and b"socket activation:" in proc.stderr and reason in proc.stderr, proc.stderr

    rejected(None, "1", b"inherited fd 3")
    for count in ("-1", "bogus", "1025", b"\xff"):
        rejected(None, count, b"LISTEN_FDS")
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
        rejected(udp, "1", b"listening TCP socket")
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as unbound:
        rejected(unbound, "1", b"listening TCP socket")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as local:
        local.bind("")  # Linux allocates a free abstract name.
        local.listen()
        rejected(local, "1", b"listening TCP socket")
    with socket.create_server(("127.0.0.1", 0)) as inherited:
        rejected(inherited, "2", b"inherited fd 4")
        with socket.create_server(("127.0.0.1", 0)) as second:
            assert launch(inherited, "check", second).returncode == 0
            assert os.get_blocking(second.fileno())
        assert launch(inherited, "check").returncode == 0
        assert os.get_blocking(inherited.fileno()), "check changed the manager's socket flags"
        config_text = config.read_text()
        config.write_text(config_text.replace(f'metrics_listen = "127.0.0.1:{monitor}"',
                                              f'metrics_listen = "127.0.0.1:{inherited.getsockname()[1]}"'))
        assert launch(inherited, "check").returncode != 0
        config.write_text(config_text)
        proc = launch(inherited, "run")
        try:
            wait_port(proc, monitor)
            assert subprocess.check_output(["curl", "--disable", "-fsS", "--noproxy", "*", "--max-time", "3",
                                            f"http://127.0.0.1:{monitor}/readyz"]) == b"ready\n"
            port = inherited.getsockname()[1]
            status = subprocess.check_output(["curl", "--disable", "-ksS", "--noproxy", "*", "--max-time", "3",
                                             "--resolve", f"standalone.test:{port}:127.0.0.1", "-o", os.devnull,
                                             "-w", "%{http_code}", f"https://standalone.test:{port}/"])
            assert status == b"404"
        finally:
            stop(proc)
    # A v6-only wildcard and an IPv4 monitor may use exactly the same port.
    with socket.create_server(("::", monitor), family=socket.AF_INET6, dualstack_ipv6=False) as v6:
        assert v6.getsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY)
        assert launch(v6, "check").returncode == 0
        # A disappearing log collector must not terminate a running service.
        with closed_pipe() as pipe:
            proc = launch(v6, "run", stderr=pipe)
        try:
            wait_port(proc, monitor)
            assert subprocess.check_output(["curl", "--disable", "-fsS", "--noproxy", "*", "--max-time", "3",
                                            f"http://127.0.0.1:{monitor}/readyz"]) == b"ready\n"
            status = subprocess.check_output(["curl", "--disable", "-ksS", "--noproxy", "*", "--max-time", "3",
                                              "--resolve", f"standalone.test:{monitor}:[::1]", "-o", os.devnull,
                                              "-w", "%{http_code}", f"https://standalone.test:{monitor}/"])
            assert status == b"404"
        finally:
            stop(proc)
    def manage(*args):
        return subprocess.check_output([binary, *args, "-c", config], cwd=work, timeout=10, env={"PATH": "", "HOME": str(work)})
    assert b"No active systemd service" in manage("reload")
    manage("user", "add", "temporary-user")
    assert b"temporary-user" in manage("user", "list")
    assert b":19443?" in manage("share", "temporary-user", "--port", "19443", "--address", "127.0.0.1")
    explicit = "6e267d31-ac15-40f1-a894-ed4e69710603"
    assert explicit.encode() in manage("user", "add", "explicit-user", explicit)
    assert f"explicit-user\t{explicit}".encode() in manage("user", "list")
    saved = config.read_bytes()
    for invalid in [("temporary-user",), ("explicit-user", explicit), ("unused", "bad-uuid"),
                    ("unused", explicit), ("unused", explicit, "extra")]:
        result = subprocess.run([binary, "user", "add", *invalid, "-c", config], cwd=work,
                                env={"PATH": "", "HOME": str(work)}, capture_output=True)
        assert result.returncode != 0 and result.stderr, invalid
        assert config.read_bytes() == saved
    manage("user", "remove", "explicit-user")
    manage("user", "remove", "temporary-user")
    assert b"temporary-user" not in manage("user", "list")
    print("Socket activation validated and served the inherited listener and independent monitor.")


def smoke(work, archive, client_binary):
    with tarfile.open(archive, "r:gz") as bundle:
        assert bundle.getnames() == ["reality-ktls"]
        member = bundle.getmember("reality-ktls")
        assert member.isfile()
        bundle.extract(member, work, filter="data")
    binary = work / "reality-ktls"
    # Reject undecodable arguments without echoing a path or a credential.
    for executable in (binary, client_binary):
        for index, args in [(1, [b"bad\xffcommand"]), (3, ["check", "-c", b"private\xffpath"])]:
            bad = subprocess.run([executable, *args], capture_output=True, cwd=work, timeout=5)
            assert bad.returncode == 1 and not bad.stdout
            assert bad.stderr == f"error: argument {index} must be valid UTF-8\n".encode()
        # The OS also allows arbitrary bytes in the program name.
        subprocess.run([b"binary\xff", "--help"], executable=executable, check=True,
                       stdout=subprocess.DEVNULL, cwd=work, timeout=5)
    disabled = subprocess.run([binary, "client", "--help"], capture_output=True, cwd=work, timeout=5,
                              env={"PATH": "", "HOME": str(work)})
    assert disabled.returncode != 0 and b"client support was not built into this binary" in disabled.stderr
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt",
                    "ec_paramgen_curve:prime256v1", "-nodes", "-keyout", "key.pem",
                    "-out", "cert.pem", "-days", "1", "-subj", "/CN=standalone.test",
                    "-addext", "subjectAltName=DNS:standalone.test"], cwd=work, check=True, timeout=10)
    cert = ssl.PEM_cert_to_DER_cert((work / "cert.pem").read_text())
    pin = hashlib.sha256(cert).hexdigest()
    port, socks, fresh_socks, monitor = free_ports(4)
    config = work / "config.toml"
    def write_config(uuid, extra=""):
        config.write_text(f'''listen = ["127.0.0.1:{port}"]
{extra}
[ktls]
domains = ["standalone.test"]
cert = "cert.pem"
key = "key.pem"
[[users]]
name = "test"
uuid = "{uuid}"
''')
    user = "b831381d-6324-4d53-ad4f-8cda48b30811"
    write_config(user)
    def cli(*args):
        return subprocess.check_output([binary, *args], cwd=work, timeout=10, env={"PATH": "", "HOME": str(work)})
    # The name of the backup can already belong to the service. An edit must
    # leave the key alone, and then says so.
    unusual = work / "unusual.toml"
    secret = work / "unusual.toml.bak"
    secret.write_bytes((work / "key.pem").read_bytes())
    original = config.read_text().replace("key.pem", secret.name)
    unusual.write_text(original)
    refused = subprocess.run([binary, "user", "add", "backup-check", "-c", unusual], cwd=work,
                             capture_output=True, timeout=10, env={"PATH": "", "HOME": str(work)})
    assert refused.returncode != 0 and b"or a file it uses" in refused.stderr, refused
    assert secret.read_bytes() == (work / "key.pem").read_bytes()
    assert unusual.read_text() == original
    unusual.write_text(config.read_text())
    secret.unlink()
    cli("user", "add", "backup-check", "-c", unusual)
    assert secret.read_text() == config.read_text()
    assert b"backup-check" in cli("user", "list", "-c", unusual)
    cli("check", "-c", unusual)

    write_config(user, 'log_file = "future/logs/service.log"')
    cli("check", "-c", config)
    assert not (work / "future").exists(), "check should never create runtime directories"
    for invalid in (".", "cert.pem/service.log", config.name, "cert.pem", "key.pem"):
        write_config(user, f'log_file = "{invalid}"')
        assert subprocess.run([binary, "check", "-c", config], capture_output=True, timeout=5).returncode != 0
    write_config(user)
    cli("check", "-c", config)
    check_closed_output(binary, client_binary, config)
    # A one-shot read can still be fed by a pipe.
    piped = work / "piped.toml"
    piped.symlink_to("/dev/stdin")
    subprocess.run([binary, "check", "-c", piped], cwd=work,
                   input=config.read_bytes(), timeout=5, check=True)
    link = work / "profile"
    link.write_bytes(cli("share", "-c", config, "test", "--address", "127.0.0.1"))
    with contextlib.ExitStack() as stack:
        notify = stack.enter_context(socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM))
        # Linux paths are byte strings, including the manager's socket.
        notify.bind(os.fsencode(work) + b"/notify-\xff")
        notify.settimeout(5)
        server = start(stack, binary, "run", "-c", config, "--no-kernel-tls", cwd=work,
                       NOTIFY_SOCKET=notify.getsockname())

        def ready(sequence, outcome):
            message = notify.recv(4096).decode()
            assert message == f"READY=1\nSTATUS=Config reload {sequence} {outcome}", message

        sequence = 0

        def reload(outcome, *, repeat=False):
            nonlocal sequence
            server.send_signal(signal.SIGHUP)
            for i in range(2 if repeat else 1):
                assert notify.recv(4096) == b"RELOADING=1"
                # A second request during preparation must wait its turn.
                if repeat and i == 0:
                    server.send_signal(signal.SIGHUP)
                sequence += 1
                ready(sequence, outcome)

        ready(0, "ready")
        wait_port(server, port)
        status = subprocess.check_output(["curl", "--disable", "-ksS", "--noproxy", "*", "--max-time", "4",
                                          "--resolve", f"standalone.test:{port}:127.0.0.1",
                                          "-o", os.devnull, "-w", "%{http_code}",
                                          f"https://standalone.test:{port}/"])
        assert status == b"404", status
        client = start(stack, client_binary, "client", "--listen", f"127.0.0.1:{socks}",
                       "--link-file", link, "--tls-pin", pin, cwd=work)
        wait_port(client, socks)
        # The HTTP server is the test destination. Only enable local egress for this loopback fixture.
        origin = stack.enter_context(http.server.HTTPServer(("127.0.0.1", 0), Origin))
        threading.Thread(target=origin.serve_forever, daemon=True).start()
        stack.callback(origin.shutdown)
        request = ["curl", "--disable", "-fs", "--max-time", "3", "--noproxy", "", "--socks5-hostname",
                   f"127.0.0.1:{socks}", f"http://127.0.0.1:{origin.server_port}/"]
        assert subprocess.run(request, stdout=subprocess.PIPE).returncode != 0
        write_config(user, "allow_private_destinations = true")
        reload("applied", repeat=True)
        assert subprocess.check_output(request) == b"standalone round trip"
        # A special file at a persistent input must not stall the service or an edit.
        for source in (config, work / "cert.pem", work / "key.pem"):
            saved = source.rename(work / "saved")
            try:
                os.mkfifo(source)
                if source == config:
                    edit = subprocess.run([binary, "user", "add", "blocked", "-c", config],
                                          cwd=work, timeout=5, capture_output=True)
                    assert edit.returncode != 0 and b"regular file" in edit.stderr, edit
                reload("rejected")
            finally:
                saved.replace(source)
            assert subprocess.check_output(request) == b"standalone round trip"
        # A misplaced log must not append to a live config or its credentials.
        for source in (config, work / "cert.pem", work / "key.pem"):
            write_config(user, f'log_file = "{source.name}"')
            before = source.read_bytes()
            reload("rejected")
            assert source.read_bytes() == before
            assert subprocess.check_output(request) == b"standalone round trip"
        config.write_text("invalid = [")
        reload("rejected")
        # A rejected reload must leave the old generation serving.
        assert subprocess.check_output(request) == b"standalone round trip"
        os.mkfifo(work / "log-pipe")
        for target in (".", "log-pipe"):
            write_config(user, f'allow_private_destinations = true\nlog_file = "{target}"')
            reload("log-file-failed")
            assert subprocess.check_output(request) == b"standalone round trip"
        # A deferred monitoring change must still install the credential revocation.
        write_config("22222222-2222-4222-8222-222222222222",
                     f'allow_private_destinations = true\nmetrics_listen = "127.0.0.1:{monitor}"')
        reload("applied")
        assert subprocess.run(request, capture_output=True).returncode != 0
        fresh_link = work / "replacement-profile"
        fresh_link.write_bytes(cli("share", "-c", config, "test", "--address", "127.0.0.1"))
        with closed_pipe() as pipe:
            fresh_client = start(stack, client_binary, "client", f"--listen=127.0.0.1:{fresh_socks}",
                                 f"--link-file={fresh_link}", f"--tls-pin={pin}", cwd=work, stderr=pipe)
        wait_port(fresh_client, fresh_socks)
        fresh_request = [f"127.0.0.1:{fresh_socks}" if arg == f"127.0.0.1:{socks}" else arg for arg in request]
        assert subprocess.check_output(fresh_request) == b"standalone round trip"
        assert subprocess.run(request, capture_output=True).returncode != 0
        check_client_shutdown(client, socks, signal.SIGINT)
        check_client_shutdown(fresh_client, fresh_socks, signal.SIGTERM)
        # Leave a worker reading an incomplete request as the service exits.
        with socket.create_connection(("127.0.0.1", port), timeout=3) as pending:
            pending.sendall(b"\x16\x03")
            server.terminate()
            assert notify.recv(4096) == b"STOPPING=1"
            assert server.wait(timeout=5) == 0
            with contextlib.suppress(ConnectionResetError):
                assert pending.recv(1) == b""
    print("Standalone package passed userspace TLS, authenticated transfer, private egress, revocation and client shutdown checks.")
    check_socket_activation(binary, work, port, monitor)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        smoke(Path(directory), Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve())
