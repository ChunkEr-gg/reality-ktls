"""TCP echo server and SOCKS5 client for the large-first-request check.

  tcp_echo.py serve PORT
  tcp_echo.py check SOCKS_PORT DEST_PORT SIZE

`check` connects through the SOCKS5 proxy to 127.0.0.1:DEST_PORT, sends SIZE
random bytes in one write and expects exactly those bytes back, with nothing
extra. A server that loses or duplicates the start of the stream fails it.
"""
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


def check(socks_port, dest_port, size):
    payload = os.urandom(size)
    s = socket.create_connection(("127.0.0.1", socks_port), timeout=15)
    s.sendall(b"\x05\x01\x00")
    if s.recv(2) != b"\x05\x00":
        return "SOCKS greeting refused"
    s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") + dest_port.to_bytes(2, "big"))
    reply = s.recv(10)
    if len(reply) < 2 or reply[1] != 0:
        return f"SOCKS connect failed {reply!r}"
    s.sendall(payload)
    got = b""
    s.settimeout(3)
    try:
        while len(got) < size + 1:
            chunk = s.recv(65536)
            if not chunk:
                break
            got += chunk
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
