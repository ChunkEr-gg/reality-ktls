"""Minimal SOCKS5 upstream for the `[outbound] proxy` check.

  socks5.py PORT USER PASS

Requires username/password auth (RFC 1929), accepts CONNECT only, and prints
one `CONNECT <host>:<port>` line per request so the harness can see which
destinations reached it and in which form (the server must send an IP).
"""
import socket
import struct
import sys
import threading


def recv_exact(s, n):
    buf = b""
    while len(buf) < n:
        chunk = s.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("short read")
        buf += chunk
    return buf


def pump(a, b):
    try:
        while data := a.recv(65536):
            b.sendall(data)
    except OSError:
        pass
    finally:
        try:
            b.shutdown(socket.SHUT_WR)
        except OSError:
            pass


def handle(conn, user, password):
    with conn:
        ver, n = recv_exact(conn, 2)
        methods = recv_exact(conn, n)
        if ver != 5 or 2 not in methods:
            conn.sendall(b"\x05\xff")
            return
        conn.sendall(b"\x05\x02")
        _, ulen = recv_exact(conn, 2)
        u = recv_exact(conn, ulen)
        (plen,) = recv_exact(conn, 1)
        p = recv_exact(conn, plen)
        if (u.decode(), p.decode()) != (user, password):
            print("AUTH-FAILED", flush=True)
            conn.sendall(b"\x01\x01")
            return
        conn.sendall(b"\x01\x00")
        ver, cmd, _, atyp = recv_exact(conn, 4)
        if atyp == 1:
            host = socket.inet_ntop(socket.AF_INET, recv_exact(conn, 4))
        elif atyp == 4:
            host = socket.inet_ntop(socket.AF_INET6, recv_exact(conn, 16))
        elif atyp == 3:
            (hl,) = recv_exact(conn, 1)
            host = recv_exact(conn, hl).decode()
        else:
            return
        (port,) = struct.unpack("!H", recv_exact(conn, 2))
        print(f"CONNECT {host}:{port}", flush=True)
        if cmd != 1:
            conn.sendall(b"\x05\x07\x00\x01" + bytes(6))
            return
        try:
            up = socket.create_connection((host, port), timeout=5)
        except OSError:
            conn.sendall(b"\x05\x05\x00\x01" + bytes(6))
            return
        up.settimeout(None)
        with up:
            conn.sendall(b"\x05\x00\x00\x01" + bytes(6))
            t = threading.Thread(target=pump, args=(up, conn), daemon=True)
            t.start()
            pump(conn, up)
            t.join()


def main():
    port, user, password = int(sys.argv[1]), sys.argv[2], sys.argv[3]
    listener = socket.create_server(("127.0.0.1", port))
    while True:
        conn, _ = listener.accept()
        threading.Thread(target=handle, args=(conn, user, password), daemon=True).start()


if __name__ == "__main__":
    main()
