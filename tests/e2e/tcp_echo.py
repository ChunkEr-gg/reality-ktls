"""TCP echo server and SOCKS5 client for the large-first-request check.

  tcp_echo.py serve PORT
  tcp_echo.py check SOCKS_PORT DEST_PORT SIZE

`check` connects through the SOCKS5 proxy to 127.0.0.1:DEST_PORT, sends SIZE
random bytes in one write and expects exactly those bytes back, with nothing
extra. A server that loses or duplicates the start of the stream fails it.
"""
from concurrent.futures import ThreadPoolExecutor
from contextlib import suppress
import os
import socket
import sys
import threading


def serve(port):
    listener = socket.create_server(("127.0.0.1", port))
    while True:
        conn, _ = listener.accept()
        threading.Thread(target=echo, args=(conn,), daemon=True).start()


def echo(conn):
    with conn:
        while data := conn.recv(65536):
            conn.sendall(data)


def recv_exact(s, n):
    buf = bytearray()
    while len(buf) < n:
        chunk = s.recv(min(65536, n - len(buf)))
        if not chunk:
            break
        buf += chunk
    return bytes(buf)


def check(socks_port, dest_port, size):
    payload = os.urandom(size)
    with socket.create_connection(("127.0.0.1", socks_port), timeout=15) as sock:
        return exchange(sock, dest_port, payload)


def exchange(s, dest_port, payload):
    s.sendall(b"\x05\x01\x00")
    if recv_exact(s, 2) != b"\x05\x00":
        return "SOCKS greeting refused"
    s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") + dest_port.to_bytes(2, "big"))
    reply = recv_exact(s, 10)
    if len(reply) != 10 or reply[:4] != b"\x05\x00\x00\x01":
        return f"SOCKS connect failed {reply!r}"
    # Read while sending so a large transfer cannot deadlock on full
    # buffers. A complete echo must not hide a failed sender.
    size = len(payload)
    s.settimeout(120)

    def send():
        try:
            s.sendall(payload)
        except OSError:
            # Wake the receiver even if the other endpoint is still open.
            with suppress(OSError):
                s.shutdown(socket.SHUT_RD)
            raise

    with ThreadPoolExecutor(max_workers=1) as sender:
        sent = sender.submit(send)
        got = b""
        try:
            got = recv_exact(s, size)
        finally:
            if len(got) != size:
                with suppress(OSError):
                    s.shutdown(socket.SHUT_WR)
        sent.result()
    if len(got) == size:
        s.settimeout(0.5)
        try:
            got += s.recv(65536)
        except socket.timeout:
            pass
    if got == payload:
        return None
    if got.endswith(payload):
        return f"{len(got) - size} extra bytes before the payload"
    return f"sent {size} bytes, got {len(got)} back, not equal"


if __name__ == "__main__":
    if sys.argv[1] == "serve":
        serve(int(sys.argv[2]))
    else:
        error = check(int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4]))
        print(error or "ok")
        sys.exit(1 if error else 0)
