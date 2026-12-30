"""An app's next request must not reach the site that the HTTP proxy connected
it to, even if the site keeps that connection open. Usage: http_reuse.py PORT"""

import socket
import sys

SIZE = 300_000
BODY = bytes(i % 251 for i in range(SIZE))


def read_until(sock, enough):
    data = b""
    while not enough(data):
        part = sock.recv(65536)
        if not part:
            sys.exit(f"ended after {len(data)} bytes: {data[:200]!r}")
        data += part
    return data


def main():
    web = socket.create_server(("127.0.0.1", 0))
    web.settimeout(20)
    app = socket.create_connection(("127.0.0.1", int(sys.argv[1])), timeout=20)
    at = f"127.0.0.1:{web.getsockname()[1]}"
    chunked = b"".join(b"%x\r\n%s\r\n" % (len(c), c) for c in (BODY[i:i + 7000] for i in range(0, SIZE, 7000)))
    head = f"POST http://{at}/ HTTP/1.1\r\nHost: {at}\r\nTransfer-Encoding: chunked\r\n\r\n"
    app.sendall(head.encode() + chunked + b"0\r\n\r\n")
    site, _ = web.accept()
    site.settimeout(20)
    request = read_until(site, lambda data: data.endswith(b"\r\n0\r\n\r\n"))
    assert request.split(b"\r\n\r\n", 1)[1] == chunked + b"0\r\n\r\n", "the body changed"

    site.sendall(b"HTTP/1.1 200 OK\r\nConnection: keep-alive\r\nContent-Length: %d\r\n\r\n%s" % (SIZE, BODY))
    answer, body = read_until(app, lambda data: data.endswith(BODY)).split(b"\r\n\r\n", 1)
    assert body == BODY, "the answer changed"
    assert b"\r\nConnection: close" in answer and b"keep-alive" not in answer, answer
    app.sendall(b"GET http://other.test/ HTTP/1.1\r\nHost: other.test\r\nCookie: secret\r\n\r\n")
    app.shutdown(socket.SHUT_WR)
    more = site.recv(65536)
    assert not more, f"the site got {more!r}"


main()
