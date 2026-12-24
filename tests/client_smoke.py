"""Check a packaged native client on Linux or macOS.

  client_smoke.py ARCHIVE

The binary from the release archive runs as the client and as two servers on
loopback: one with a TLS certificate, and one with REALITY that has the first
as its cover. TCP goes through the SOCKS5 and the HTTP proxy, UDP through
SOCKS5 with and without XUDP. Needs Python 3.9 or newer and openssl.
"""
import contextlib
import hashlib
import os
from pathlib import Path
import re
import socket
import ssl
import struct
import subprocess
import sys
import tarfile
import tempfile
import threading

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


def check_udp(proxy, port):
    control, relay = socks(proxy, 3, 0)
    with control, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(10)
        header = b"\x00\x00\x00\x01" + LOOPBACK + struct.pack("!H", port)
        # macOS sends no datagram above 9216 bytes, XUDP none above 8192.
        for size in (1, 1200, 8192):
            payload = os.urandom(size)
            sock.sendto(header + payload, relay)
            assert sock.recvfrom(65535)[0] == header + payload, f"UDP datagram of {size} bytes"


def smoke(work, archive):
    binary = unpack(archive, work)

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
            wait_port(start(stack, binary, "run", "-c", config, cwd=work), port)

        @contextlib.contextmanager
        def client(path, *options):
            with contextlib.ExitStack() as running:
                process = start(running, binary, "client", "--link-file", work / f"{path}.link",
                                "--listen", f"127.0.0.1:{socks_port}",
                                "--http-listen", f"127.0.0.1:{http_port}", *options, cwd=work)
                wait_port(process, socks_port)
                wait_port(process, http_port)
                yield

        for path, trust in (("tls", ["--tls-pin", pin]), ("reality", [])):
            for mode in ([], ["--xudp"]):
                with client(path, *trust, *mode):
                    check_tcp(socks(socks_port, 1, tcp_port)[0], 4 << 20)
                    check_tcp(http_connect(http_port, tcp_port), 4 << 20)
                    check_udp(socks_port, udp_port)
                print("PASS", path, *mode, "SOCKS5 TCP, HTTP CONNECT and UDP", flush=True)

        # Nothing may reach the destination around the server or past its pin.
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
