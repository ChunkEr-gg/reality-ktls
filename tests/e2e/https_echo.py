"""Loopback TLS 1.3 origin for the bidirectional Vision transfer check."""

from http.server import BaseHTTPRequestHandler, HTTPServer
from hashlib import sha256
from pathlib import Path
import shutil
import socket
import ssl
import sys
import tempfile

PRIMER = 512


class Echo(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_POST(self):
        length = int(self.headers["Content-Length"])
        with tempfile.TemporaryFile() as payload:
            primer = self.rfile.read(min(PRIMER, length))
            payload.write(primer)
            # Acknowledge the first small application record before the client
            # sends more. This keeps it separate from the bulk upload.
            self.wfile.write(b"HTTP/1.1 103 Early Hints\r\n\r\n")
            remaining = length - len(primer)
            while remaining:
                chunk = self.rfile.read(min(remaining, 65536))
                if not chunk:
                    self.send_error(400, "Incomplete request body")
                    return
                payload.write(chunk)
                remaining -= len(chunk)
            payload.seek(0)
            self.send_response(200)
            self.send_header("Content-Length", str(length))
            self.end_headers()
            shutil.copyfileobj(payload, self.wfile, length=65536)


def serve(port, certificate, key):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.load_cert_chain(certificate, key)
    with HTTPServer(("127.0.0.1", port), Echo) as server:
        server.socket = context.wrap_socket(server.socket, server_side=True)
        server.serve_forever()


def response_headers(stream, status):
    line = stream.readline()
    if not line.startswith(f"HTTP/1.1 {status} ".encode()):
        raise RuntimeError(f"expected HTTP {status}, got {line!r}")
    while (line := stream.readline()) != b"\r\n":
        if not line:
            raise EOFError("incomplete response headers")


def check(socks_port, port, certificate, payload):
    context = ssl.create_default_context(cafile=certificate)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    length = Path(payload).stat().st_size
    with socket.create_connection(("127.0.0.1", socks_port), timeout=30) as sock:
        with sock.makefile("rb") as control:
            sock.sendall(b"\x05\x01\x00")
            if control.read(2) != b"\x05\x00":
                raise RuntimeError("SOCKS greeting refused")
            sock.sendall(b"\x05\x01\x00\x01\x7f\x00\x00\x01" + port.to_bytes(2, "big"))
            if control.read(10)[:4] != b"\x05\x00\x00\x01":
                raise RuntimeError("SOCKS connect failed")
        with context.wrap_socket(sock, server_hostname="test.vless.local") as tls:
            with tls.makefile("rb") as reply, open(payload, "rb") as source:
                tls.sendall(
                    b"POST / HTTP/1.1\r\nHost: test.vless.local\r\nConnection: close\r\n"
                    b"Expect: 100-continue\r\nContent-Length: " + str(length).encode() + b"\r\n\r\n"
                )
                response_headers(reply, 100)
                tls.sendall(source.read(PRIMER))
                response_headers(reply, 103)
                while chunk := source.read(65536):
                    tls.sendall(chunk)
                response_headers(reply, 200)
                digest = sha256()
                while chunk := reply.read(65536):
                    digest.update(chunk)
                print(digest.hexdigest())


if __name__ == "__main__":
    _, mode, *args = sys.argv
    if mode == "serve":
        serve(int(args[0]), *args[1:])
    elif mode == "check":
        check(int(args[0]), int(args[1]), *args[2:])
    else:
        raise SystemExit(f"unknown mode: {mode}")
