"""Check a packaged native client on Linux or macOS.

  client_smoke.py ARCHIVE

The binary from the release archive runs as the client and as two servers on
loopback: one with a TLS certificate, and one with REALITY that has the first
as its cover. TCP goes through the SOCKS5 and the HTTP proxy, UDP through
SOCKS5, first with options and then with profiles added
on the client's screen. Rules send some of it around the server, and the list
of connections tells what went where. On a Mac of GitHub Actions the screen
also switches the system proxy. With passwordless sudo, what the client saves
as root has to stay the user's. Needs Python 3.9 or newer and openssl.
"""
import codecs
import contextlib
import fcntl
import hashlib
import os
from pathlib import Path
import pty
import re
import resource
import select
import shutil
import signal
import socket
import ssl
import struct
import subprocess
import sys
import tarfile
import tempfile
import termios
import threading
import time

from standalone import free_ports, start, wait_port

NAME = "smoke.test"
USER = "b831381d-6324-4d53-ad4f-8cda48b30811"
LOOPBACK = socket.inet_aton("127.0.0.1")


def unpack(archive, work):
    with tarfile.open(archive, "r:gz") as bundle:
        assert bundle.getnames() == ["reality-ktls"], bundle.getnames()
        member = bundle.getmember("reality-ktls")
        assert member.isfile() and member.mode & 0o100, oct(member.mode)
        binary = work / "reality-ktls"
        binary.write_bytes(bundle.extractfile(member).read())
    binary.chmod(0o755)
    return binary


def certificate(work):
    # A config file works with every OpenSSL and with the LibreSSL of macOS.
    (work / "openssl.cnf").write_text(f"""[req]
prompt = no
distinguished_name = name
x509_extensions = extensions
[name]
CN = {NAME}
[extensions]
subjectAltName = DNS:{NAME}
""")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
                    "-config", "openssl.cnf", "-keyout", "key.pem", "-out", "cert.pem"],
                   cwd=work, check=True, timeout=30, stderr=subprocess.DEVNULL)
    der = ssl.PEM_cert_to_DER_cert((work / "cert.pem").read_text())
    return hashlib.sha256(der).hexdigest()


def serve_tcp(listener):
    def echo(conn):
        with conn, contextlib.suppress(OSError):
            while data := conn.recv(65536):
                conn.sendall(data)

    with contextlib.suppress(OSError):  # Closed at the end of the test.
        while True:
            threading.Thread(target=echo, args=(listener.accept()[0],), daemon=True).start()


def serve_udp(sock):
    with contextlib.suppress(OSError):
        while True:
            data, peer = sock.recvfrom(65535)
            sock.sendto(data, peer)


def read(sock, size):
    data = bytearray()
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise ConnectionError(f"closed after {len(data)} of {size} bytes")
        data += chunk
    return bytes(data)


def socks(proxy, command, port):
    """A SOCKS5 request (1 = CONNECT, 3 = UDP ASSOCIATE) and the address in its reply."""
    sock = socket.create_connection(("127.0.0.1", proxy), timeout=10)
    try:
        sock.sendall(b"\x05\x01\x00")
        assert read(sock, 2) == b"\x05\x00"
        sock.sendall(bytes([5, command, 0, 1]) + LOOPBACK + struct.pack("!H", port))
        reply = read(sock, 10)
        if reply[:4] != b"\x05\x00\x00\x01":
            raise ConnectionError(f"SOCKS5 reply {reply!r}")
        return sock, (socket.inet_ntoa(reply[4:8]), struct.unpack("!H", reply[8:])[0])
    except BaseException:
        sock.close()
        raise


def http_connect(proxy, port):
    sock = socket.create_connection(("127.0.0.1", proxy), timeout=10)
    try:
        sock.sendall(f"CONNECT 127.0.0.1:{port} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n".encode())
        reply = b""
        while not reply.endswith(b"\r\n\r\n"):
            reply += read(sock, 1)
        assert reply.split(b" ")[1] == b"200", reply
        return sock
    except BaseException:
        sock.close()
        raise


def check_tcp(sock, size):
    payload = os.urandom(size)
    with sock:
        # Read while sending: the echo would otherwise fill every buffer.
        sender = threading.Thread(target=sock.sendall, args=(payload,), daemon=True)
        sender.start()
        assert read(sock, size) == payload, "TCP data changed on the way"
        sender.join(10)
        sock.shutdown(socket.SHUT_WR)
        assert sock.recv(1) == b"", "extra TCP data"


def check_many(proxy, port):
    """Far more at once than fit into the files that a program starts with."""
    with contextlib.ExitStack() as stack:
        many = [stack.enter_context(socks(proxy, 1, port)[0]) for _ in range(300)]
        for i, sock in enumerate(many):
            sock.sendall(b"%04d" % i)
        for i, sock in enumerate(many):
            assert read(sock, 4) == b"%04d" % i


def check_udp(proxy, port):
    control, relay = socks(proxy, 3, 0)
    with control, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(10)
        header = b"\x00\x00\x00\x01" + LOOPBACK + struct.pack("!H", port)
        # macOS sends no datagram above 9216 bytes, the tunnel none above 8192.
        for size in (1, 1200, 8192):
            payload = os.urandom(size)
            sock.sendto(header + payload, relay)
            assert sock.recvfrom(65535)[0] == header + payload, f"UDP datagram of {size} bytes"


def check_udp_at(address):
    """Without any proxy that the app knows of."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(5)
        for size in (1, 1200, 8000):
            data = os.urandom(size)
            sock.sendto(data, address)
            answer, peer = sock.recvfrom(65535)
            assert (answer, peer) == (data, address), (len(answer), peer)


def check_blocked(proxy):
    try:
        socks(proxy, 1, 9)[0].close()
    except ConnectionError as error:
        assert "\\x05\\x02" in str(error), error  # Not allowed by the rules.
    else:
        raise AssertionError("a blocked destination was reached")


class Screen:
    """The client in a terminal of its own."""

    def __init__(self, stack, binary, *args, cwd, path="", **options):
        self.fd, terminal = pty.openpty()
        stack.callback(os.close, self.fd)
        stack.callback(os.close, terminal)
        self.terminal = terminal
        self.output = ""
        self.decoder = codecs.getincrementaldecoder("utf-8")()
        self._pending = ""
        self.cells = {}
        self.at = (1, 1)
        self._cond = threading.Condition()
        self._stop = threading.Event()
        fcntl.ioctl(terminal, termios.TIOCSWINSZ, struct.pack("4H", 24, 80, 0, 0))
        self.before = termios.tcgetattr(terminal)
        env = {"PATH": path, "HOME": str(cwd), "TERM": "xterm-256color"}
        self.process = subprocess.Popen([binary, *args], cwd=cwd, env=env, stdin=terminal, stdout=terminal,
                                        stderr=terminal, start_new_session=True, **options)
        # Drain the PTY continuously like a real terminal: macOS has a 1 KiB
        # PTY output buffer, so an unread frame blocks the TUI before it polls keys.
        self._reader = threading.Thread(target=self._pump, daemon=True)
        self._reader.start()
        stack.callback(self.kill)

    def kill(self):
        if self.process.poll() is None:
            try:
                self.process.kill()
            except PermissionError:  # It runs with sudo.
                subprocess.run(["sudo", "-n", "kill", str(self.process.pid)], check=True)
            self.process.wait(5)
        self._stop.set()
        self._reader.join(2)

    def _feed(self, chunk):
        raw = self.decoder.decode(chunk)
        self.output += raw
        text = self._pending + raw
        self._pending = ""
        if tail := re.search(r"\x1b(?:\[[?\d;]*)?$", text):
            self._pending = tail.group(0)
            text = text[:tail.start()]
        # Only what changes is drawn, so keep the rest.
        for row, column, clear, char in re.findall(r"\x1b\[(\d+);(\d+)H|(\x1b\[2J)|\x1b\[[?\d;]*[A-Za-z]|([^\x1b])", text):
            if row:
                self.at = (int(row), int(column))
            elif clear:
                self.cells.clear()
            elif char:
                self.cells[self.at] = char
                self.at = (self.at[0], self.at[1] + 1)

    def _pump(self):
        while True:
            try:
                ready = select.select([self.fd], [], [], 0.05)[0]
            except (OSError, ValueError):
                return
            if ready:
                try:
                    chunk = os.read(self.fd, 65536)
                except OSError:
                    return
                if not chunk:
                    return
                with self._cond:
                    self._feed(chunk)
                    self._cond.notify_all()
            elif self._stop.is_set():
                return

    def text(self):
        with self._cond:
            return "\n".join("".join(self.cells.get((row, column), " ") for column in range(1, 81))
                             for row in range(1, 25))

    def expect(self, *texts):
        deadline = time.monotonic() + 20
        with self._cond:
            while True:
                screen = "\n".join("".join(self.cells.get((row, column), " ") for column in range(1, 81))
                                   for row in range(1, 25))
                missing = [text for text in texts if text not in screen]
                if not missing:
                    return
                remaining = deadline - time.monotonic()
                if remaining <= 0 or self.process.poll() is not None:
                    raise AssertionError(f"no {missing} on the screen:\n{screen}")
                self._cond.wait(min(0.2, remaining))

    def press(self, keys):
        os.write(self.fd, keys.encode())

    def paste(self, text):
        self.press(f"\x1b[200~{text}\x1b[201~")

    def wait_port(self, port):
        try:
            wait_port(self.process, port)
        except TimeoutError as error:
            raise AssertionError(f"port {port} did not open:\n{self.text()}") from error

    def end(self):
        """The terminal has to be as it was."""
        deadline = time.monotonic() + 10
        while self.process.poll() is None and time.monotonic() < deadline:
            time.sleep(0.05)
        self._stop.set()
        self._reader.join(2)
        assert self.process.poll() == 0, (self.process.poll(), self.output)
        for restored in ("\x1b[?1049l", "\x1b[?2004l", "\x1b[?1007r"):
            assert restored in self.output, self.output
        assert termios.tcgetattr(self.terminal) == self.before, "the terminal is still in raw mode"


def check_screen(work, binary, pin, ports, tcp_port, udp_port):
    socks_port, http_port = ports
    links = [(work / f"{path}.link").read_text().strip() for path in ("tls", "reality")]
    # A test does not ask GitHub for updates.
    folder = work / ("Library/Application Support" if sys.platform == "darwin" else ".config") / "reality-ktls"
    folder.mkdir(parents=True)
    # Loopback counts as the local network, which goes around the server.
    (folder / "client.toml").write_text("[settings]\ncheck_updates = false\n"
                                        "[settings.routing]\nprivate_direct = false\n")
    with contextlib.ExitStack() as stack:
        screen = Screen(stack, binary, "client", cwd=work)
        screen.expect("Add profiles")
        screen.paste("\r".join(links) + "\r")
        screen.press("\t")
        screen.paste(pin)
        screen.press("\r")
        screen.expect("Added 2 profiles.")
        screen.press("s\x15")
        screen.paste(f"127.0.0.1:{socks_port}")
        screen.press("\t\t\x15")
        screen.paste(f"127.0.0.1:{http_port}")
        screen.press("\r")
        screen.expect("Saved.")
        for name in ("tls", "reality"):
            screen.press("\r")
            screen.wait_port(socks_port)
            screen.expect("Running")
            check_tcp(socks(socks_port, 1, tcp_port)[0], 1 << 20)
            check_tcp(http_connect(http_port, tcp_port), 1 << 20)
            check_udp(socks_port, udp_port)
            screen.expect("0 direct, 0 blocked")
            if name == "tls":
                screen.press("\r")
                screen.expect("Disconnected.")
                screen.press("j")
            print("PASS", name, "from the screen", flush=True)
        screen.press("r\t \t\t")
        screen.paste("port:9")
        screen.press("\r")
        screen.expect("Saved. The next connection uses the changes.")
        screen.press("\r")
        screen.expect("Disconnected.", "1 rule, local network direct")
        screen.press("\r")
        screen.wait_port(socks_port)
        check_tcp(socks(socks_port, 1, tcp_port)[0], 1 << 20)
        check_udp(socks_port, udp_port)
        check_blocked(socks_port)
        screen.expect("2 direct, 1 blocked")
        print("PASS rules from the screen", flush=True)
        screen.press("l")
        screen.expect("The next connection uses the changes.", "End newest")
        # What the wheel sends, too.
        screen.press("\x1b[A" * 3)
        screen.expect("Log")
        screen.press("\x1b")
        screen.expect("2 direct, 1 blocked")
        print("PASS the log has a window", flush=True)
        check_connections(screen, socks_port, tcp_port, udp_port)
        if sys.platform == "darwin" and os.environ.get("GITHUB_ACTIONS"):
            check_system_proxy(screen, socks_port, http_port)
        else:
            screen.press("q")
            screen.end()

        # The profiles are still there. A signal ends it as well.
        screen = Screen(stack, binary, "client", "tui", cwd=work)
        screen.expect("Not connected", "Transport", "quit")
        screen.press("\r")
        screen.wait_port(socks_port)
        screen.process.send_signal(signal.SIGTERM)
        screen.end()
        print("PASS the terminal is restored", flush=True)
    assert "check_updates = false" in (folder / "client.toml").read_text()
    for mode in (0o700, 0o600):
        name = {0o700: "", 0o600: "client.toml"}[mode]
        assert (folder / name).stat().st_mode & 0o777 == mode


def check_sudo(work, binary):
    """On a Mac, sudo leaves HOME as it is, so root saves in the home of the user."""
    sudo = shutil.which("sudo")
    if not sudo or subprocess.run([sudo, "-n", "true"], stderr=subprocess.DEVNULL).returncode:
        print("SKIP the client with sudo, which wants a password", flush=True)
        return
    home = work / "it's a home"
    home.mkdir()
    folder = home / ("Library/Application Support" if sys.platform == "darwin" else ".config") / "reality-ktls"
    as_root = [sudo, "-n", binary, "client"]
    if sys.platform != "darwin":
        # GitHub sets the other for everybody, in /etc/environment.
        as_root[2:2] = ["env", "-u", "XDG_CONFIG_HOME", f"HOME={home}"]

    def client(*command, denied=False):
        with contextlib.ExitStack() as stack:
            screen = Screen(stack, *command, cwd=home, path=os.environ["PATH"])
            if denied:
                assert screen.process.wait(20) == 1
                screen._stop.set()
                screen._reader.join(2)
                return screen.output
            if command[0] == sudo:
                screen.expect("Add profiles")
                screen.paste((work / "reality.link").read_text().strip() + "\r")
                screen.press("\r")
                screen.expect("Added 1 profile.")
            else:
                screen.expect("Transport")
                screen.press("s\r")
                screen.expect("Saved.")
            screen.press("q")
            assert screen.process.wait(20) == 0, screen.output

    try:
        client(*as_root)
        files = [folder / "client.lock", folder / "client.toml"]
        for path in (*home.rglob("*"), *files):
            assert path.stat().st_uid == os.getuid(), (path, path.stat())
        client(binary, "client")
        print("PASS what a client with sudo saves is the user's", flush=True)
        # As an older client left it. The command that the client shows has to repair it.
        for paths in (files, files[1:], [folder]):
            subprocess.run([sudo, "-n", "chown", "-R", "0:0", *paths], check=True)
            error = client(binary, "client", denied=True)
            assert "belongs to root" in error and "run: sudo chown -R " in error, error
            subprocess.run(error.split("run: ")[1].strip(), shell=True, check=True)
            client(binary, "client")
        print("PASS the client shows how to get back what root has", flush=True)
    finally:
        subprocess.run([sudo, "-n", "chown", "-R", str(os.getuid()), home], check=True)


def check_connections(screen, socks_port, tcp_port, udp_port):
    # Nothing is noted before the list is open.
    screen.press("c")
    screen.expect("Connections: 0 active, 0 recent", "None yet.")
    sock = socks(socks_port, 1, tcp_port)[0]
    with sock:
        sock.sendall(bytes(2048))
        read(sock, 2048)
        screen.expect("Connections: 1 active, 0 recent", f"127.0.0.1:{tcp_port}", "2.0 kB", "active since",
                      f"App    127.0.0.1:{sock.getsockname()[1]}, SOCKS5", "Route  direct, local network")
    screen.expect("Connections: 0 active, 1 recent", "closed at")
    check_udp(socks_port, udp_port)
    check_blocked(socks_port)
    screen.expect("Connections: 0 active, 3 recent", "blocked at", "Route  block, rule port:9")
    screen.press("/udp\r")
    screen.expect("Route  direct, local network", f"127.0.0.1:{udp_port}", "Esc clear")
    screen.press("\x1b")
    screen.expect("Route  block, rule port:9", "Esc close")
    screen.press("\x1b")
    screen.expect("c connections", "4 direct, 2 blocked")
    print("PASS the list of connections", flush=True)


def check_system_proxy(screen, socks_port, http_port):
    def proxies():
        text = subprocess.check_output(["/usr/sbin/scutil", "--proxy"], text=True, timeout=10)
        found = dict(re.findall(r"^  (\w+) : (.+)$", text, re.MULTILINE))
        return [found.get(f"{kind}Port") if found.get(f"{kind}Enable") == "1" else None
                for kind in ("SOCKS", "HTTP", "HTTPS")]

    before = proxies()
    screen.press("p")
    screen.expect("The system uses the client now.")
    assert proxies() == [str(socks_port), str(http_port), str(http_port)], proxies()
    screen.press("p")
    screen.expect("The system proxy is as it was before.")
    assert proxies() == before, (before, proxies())
    # Leaving it on is up to the end of the client.
    screen.press("p")
    screen.expect("The system uses the client now.")
    screen.process.send_signal(signal.SIGTERM)
    screen.end()
    assert proxies() == before, (before, proxies())
    print("PASS the system proxy is set and restored", flush=True)


def smoke(work, archive):
    binary = unpack(archive, work)
    # The programs start with as few open files as a Mac gives them. This one needs more.
    few = ("/bin/sh", "-c", 'ulimit -Sn 256 && exec "$0" "$@"', binary)
    most = resource.getrlimit(resource.RLIMIT_NOFILE)[1]
    resource.setrlimit(resource.RLIMIT_NOFILE, (4096 if most == resource.RLIM_INFINITY else min(4096, most), most))

    def cli(*args):
        return subprocess.check_output([binary, *args], cwd=work, timeout=30, text=True)

    manifest = (Path(__file__).resolve().parent.parent / "Cargo.toml").read_text()
    version = re.search(r'^version = "(.+)"$', manifest, re.MULTILINE).group(1)
    assert cli("version") == f"reality-ktls {version}\n"
    assert "--link-file" in cli("client", "--help")

    pin = certificate(work)
    private = re.search(r'private_key = "(.+?)"', cli("generate", "x25519")).group(1)
    tls_port, reality_port, socks_port, http_port = free_ports(4)
    sections = {
        "tls": (tls_port, f'[ktls]\ndomains = ["{NAME}"]\ncert = "cert.pem"\nkey = "key.pem"'),
        "reality": (reality_port, f'[reality]\nprivate_key = "{private}"\n'
                                  f'covers = ["127.0.0.1:{tls_port}"]\nserver_names = ["{NAME}"]'),
    }
    with contextlib.ExitStack() as stack:
        tcp = stack.enter_context(socket.create_server(("127.0.0.1", 0)))
        udp = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        udp.bind(("127.0.0.1", 0))
        threading.Thread(target=serve_tcp, args=(tcp,), daemon=True).start()
        threading.Thread(target=serve_udp, args=(udp,), daemon=True).start()
        tcp_port, udp_port = tcp.getsockname()[1], udp.getsockname()[1]

        for path, (port, section) in sections.items():
            config = work / f"{path}.toml"
            config.write_text(f'listen = ["127.0.0.1:{port}"]\nallow_private_destinations = true\n'
                              f'{section}\n[[users]]\nname = "test"\nuuid = "{USER}"\n')
            (work / f"{path}.link").write_text(cli("share", "-c", config, "test", "--address", "127.0.0.1"))
            wait_port(start(stack, *few, "run", "-c", config, cwd=work), port)

        @contextlib.contextmanager
        def client(path, *options):
            with contextlib.ExitStack() as running:
                process = start(running, *few, "client", "--link-file", work / f"{path}.link",
                                "--listen", f"127.0.0.1:{socks_port}",
                                "--http-listen", f"127.0.0.1:{http_port}", *options, cwd=work)
                wait_port(process, socks_port)
                wait_port(process, http_port)
                yield

        for path, trust in (("tls", ["--tls-pin", pin]), ("reality", [])):
            with client(path, *trust):
                check_tcp(socks(socks_port, 1, tcp_port)[0], 4 << 20)
                check_tcp(http_connect(http_port, tcp_port), 4 << 20)
                check_udp(socks_port, udp_port)
                check_many(socks_port, tcp_port)
            print("PASS", path, "SOCKS5 TCP, HTTP CONNECT and UDP", flush=True)

        check_screen(work, binary, pin, (socks_port, http_port), tcp_port, udp_port)
        check_sudo(work, binary)

        # No tunnel opens with the wrong pin, so what gets through goes direct.
        (work / "list.txt").write_text(f"# Echo\nport:{tcp_port}\n\nport:{udp_port} # UDP\n")
        for name, rules in (("rules", 'private_direct = false\nblock = ["port:9"]\ndirect = ["file:list.txt"]\n'),
                            ("the local network", 'block = ["port:9"]\n')):
            (work / "routes.toml").write_text(rules)
            with client("tls", "--tls-pin", "0" * 64, "--routes", work / "routes.toml"):
                check_tcp(socks(socks_port, 1, tcp_port)[0], 1 << 20)
                check_tcp(http_connect(http_port, tcp_port), 1 << 20)
                check_udp(socks_port, udp_port)
                check_blocked(socks_port)
            print("PASS", name, "around the server", flush=True)

        # Nothing else may reach the destination around the server or past its pin.
        with client("tls", "--tls-pin", "0" * 64):
            try:
                check_tcp(socks(socks_port, 1, tcp_port)[0], 1)
            except ConnectionError:
                print("PASS a wrong certificate pin is refused", flush=True)
            else:
                raise AssertionError("the client accepted a wrong certificate pin")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="rk-") as directory:
        smoke(Path(directory).resolve(), Path(sys.argv[1]).resolve())
