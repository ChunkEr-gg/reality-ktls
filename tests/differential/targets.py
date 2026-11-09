#!/usr/bin/env python3
"""Target services for the Vision differential harness.

Every target records the wall-clock time of its first write on each connection
to ``<log>``, one line per connection in accept order. The harness pairs those
lines with sessions so it can measure the delay between the target's first byte
and the server's first post-handshake record.

Modes:
  https   <port> <cert> <key> <root> <log>   TLS 1.3 file server
  http    <port> <root> <log>                plain HTTP file server
  echo    <port> <log>                       echoes whatever it receives
  banner  <port> <log>                       writes a banner immediately
  close   <port> <log>                       accepts and closes at once

The REALITY cover site is nginx, not a target here: REALITY's server-side
handshake needs a full TLS stack to splice the cover's ServerHello, and a
Python ``ssl`` server does not satisfy it.
"""

import contextlib
import os
import socket
import ssl
import sys
import time

BANNER = b"220 differential-harness ESMTP ready\r\n"
ECHO_PAYLOAD = b"x" * 39


def log_first_write(path, when):
    with open(path, "a", encoding="utf-8") as handle:
        handle.write(f"{when:.9f}\n")


def read_request(conn):
    """Reads one HTTP request head, tolerating a slow client."""
    data = b""
    conn.settimeout(5.0)
    while b"\r\n\r\n" not in data and len(data) < 65536:
        chunk = conn.recv(4096)
        if not chunk:
            break
        data += chunk
    return data


def resolve_under_root(root, request):
    """Resolves a request path, refusing anything that escapes ``root``."""
    try:
        path = request.split(b" ")[1].decode("latin-1")
    except (IndexError, UnicodeDecodeError):
        return None
    # Reject traversal components outright instead of resolving them, so the
    # joined path can never name a file outside the fixture root.
    parts = [part for part in path.split("/") if part not in ("", ".")]
    if any(part == ".." or "\\" in part for part in parts):
        return None
    root_real = os.path.realpath(root)
    target = os.path.join(root_real, *parts) if parts else root_real
    if not target.startswith(root_real + os.sep):
        return None
    return target if os.path.isfile(target) else None


def http_response(root, request):
    target = resolve_under_root(root, request)
    if target is None:
        return b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", None
    with open(target, "rb") as handle:
        body = handle.read()
    head = (
        b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n"
        b"Content-Length: " + str(len(body)).encode() + b"\r\nConnection: close\r\n\r\n"
    )
    return head, body


def serve_file(conn, root, log_path, first_write):
    request = read_request(conn)
    head, body = http_response(root, request)
    if not first_write[0]:
        first_write[0] = True
        log_first_write(log_path, time.time())
    if body and len(body) <= 4096:
        conn.sendall(head + body)
        return
    conn.sendall(head)
    if body:
        # 16 KiB writes, the shape a real TLS record producer uses.
        for offset in range(0, len(body), 16384):
            conn.sendall(body[offset:offset + 16384])


def listen(port):
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", port))
    listener.listen(64)
    return listener


def close_quietly(sock):
    with contextlib.suppress(OSError):
        sock.close()


def run_https(port, cert, key, root, log_path):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.maximum_version = ssl.TLSVersion.TLSv1_3
    context.load_cert_chain(cert, key)
    listener = listen(port)
    while True:
        raw, _ = listener.accept()
        first_write = [True]
        try:
            log_first_write(log_path, time.time())
            conn = context.wrap_socket(raw, server_side=True)
            serve_file(conn, root, log_path, first_write)
            conn.close()
        except (ssl.SSLError, OSError):
            close_quietly(raw)


def run_http(port, root, log_path):
    listener = listen(port)
    while True:
        conn, _ = listener.accept()
        first_write = [False]
        try:
            serve_file(conn, root, log_path, first_write)
            conn.close()
        except OSError:
            close_quietly(conn)


def run_echo(port, log_path):
    listener = listen(port)
    while True:
        conn, _ = listener.accept()
        try:
            payload = b""
            while len(payload) < len(ECHO_PAYLOAD):
                chunk = conn.recv(4096)
                if not chunk:
                    break
                payload += chunk
            log_first_write(log_path, time.time())
            conn.sendall(payload)
            conn.close()
        except OSError:
            close_quietly(conn)


def run_banner(port, log_path):
    listener = listen(port)
    while True:
        conn, _ = listener.accept()
        try:
            log_first_write(log_path, time.time())
            conn.sendall(BANNER)
            # Hold the connection open briefly so the client can read it.
            conn.settimeout(0.05)
            with contextlib.suppress(OSError):
                conn.recv(1)
            conn.close()
        except OSError:
            close_quietly(conn)


def run_close(port, _log_path):
    listener = listen(port)
    while True:
        conn, _ = listener.accept()
        # No write at all: the destination closes without sending a byte.
        conn.close()


def main(argv):
    mode = argv[1]
    if mode == "https":
        run_https(int(argv[2]), argv[3], argv[4], argv[5], argv[6])
    elif mode == "http":
        run_http(int(argv[2]), argv[3], argv[4])
    elif mode == "echo":
        run_echo(int(argv[2]), argv[3])
    elif mode == "banner":
        run_banner(int(argv[2]), argv[3])
    elif mode == "close":
        run_close(int(argv[2]), argv[3])
    else:
        raise SystemExit(f"unknown mode {mode}")


if __name__ == "__main__":
    main(sys.argv)
