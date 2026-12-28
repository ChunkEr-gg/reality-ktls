#!/usr/bin/env python3
"""Usage: probes.py COVER_PORT SERVER_PORT

Sends the same odd openings to the cover and to the server in front of it. A
stranger can do that, too, so both have to answer with the same records, end
the connection the same way, and at the same time.
"""
import random
import re
import socket
import ssl
import sys
import threading
import time

PORTS = [int(port) for port in sys.argv[1:3]]
FIN = object()
# The cover's patience in run.sh is 3 s, and the server's own one is 10 s.
TOO_LATE = 1.5
LIMIT = 20


def client_hello(name="cover.test", **settings):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    for setting, value in settings.items():
        setattr(context, setting, value)
    out = ssl.MemoryBIO()
    try:
        context.wrap_bio(ssl.MemoryBIO(), out, server_hostname=name).do_handshake()
    except ssl.SSLWantReadError:
        pass
    return out.read()


def record(body, kind=22):
    return bytes([kind, 3, 1]) + len(body).to_bytes(2, "big") + body


HELLO = client_hello()
BODY = HELLO[5:]
NOISE = random.Random(1).randbytes(300)
CCS = bytes([20, 3, 3, 0, 1, 1])
ALERT = bytes([21, 3, 3, 0, 2, 2, 40])
# Bytes to send, seconds to wait, or the end of what the client sends.
PROBES = {
    "nothing": [],
    "nothing and the end": [FIN],
    "one byte": [HELLO[:1]],
    "a record header": [HELLO[:5]],
    "half a hello": [HELLO[:200]],
    "half a hello and the end": [HELLO[:200], FIN],
    "a hello without its last byte": [HELLO[:-1]],
    "a hello": [HELLO],
    "a hello and the end": [HELLO, FIN],
    "a hello in two parts": [HELLO[:100], 1, HELLO[100:]],
    "a hello in two records": [record(BODY[:90]) + record(BODY[90:])],
    "a hello in tiny records": [b"".join(record(BODY[i : i + 1]) for i in range(len(BODY)))],
    "a hello and noise": [HELLO, 0.3, NOISE],
    "a hello and an alert": [HELLO, 0.3, ALERT],
    "a hello and a wrong Finished": [HELLO, 0.3, CCS + record(NOISE[:53], 23)],
    "two hellos": [HELLO, 0.3, HELLO],
    "TLS 1.2": [client_hello(maximum_version=ssl.TLSVersion.TLSv1_2)],
    "TLS 1.3 alone": [client_hello(minimum_version=ssl.TLSVersion.TLSv1_3)],
    "no name": [client_hello(None)],
    "an address as the name": [client_hello("192.0.2.1")],
    "another name": [client_hello("other.example")],
    "HTTP": [b"GET / HTTP/1.1\r\nHost: cover.test\r\n\r\n"],
    "half a line of HTTP": [b"GET / HT"],
    "SSH": [b"SSH-2.0-probe\r\n"],
    "zeros": [bytes(64)],
    "noise": [NOISE],
    "an alert first": [ALERT],
    "CCS first": [CCS + HELLO],
    "data first": [record(NOISE[:40], 23)],
    "an empty record": [record(b"")],
    "an empty record and a hello": [record(b"") + HELLO],
    "a record that is too long": [b"\x16\x03\x01\xff\xff" + bytes(300)],
    "TLS 5.5": [b"\x16\x05\x05" + HELLO[3:]],
    "a ServerHello": [record(b"\x02" + BODY[1:])],
    "a hello of 16 MB": [record(b"\x01\xff\xff\xff" + BODY[4:])],
    "a hello of 70 KB": [record(b"\x01\x01\x11\x70" + BODY[4:])],
    "a hello longer than it says": [record(b"\x01\x00\x00\x05" + BODY[4:])],
    "a session ID of 33 bytes": [record(BODY[:38] + b"\x21" + BODY[39:])],
}


def shape(answer):
    """The kind and length of each record; the rest as it is, but for the date."""
    records = []
    while len(answer) >= 5 and answer[0] in range(20, 24) and answer[1] == 3:
        end = 5 + int.from_bytes(answer[3:5], "big")
        records.append((answer[0], end - 5, answer[5:end] if answer[0] == 21 else b""))
        answer = answer[end:]
    return records, re.sub(rb"\r\nDate:[^\r]*", b"", answer)


def alike(cover, server):
    """The same records, but an ECDSA signature is not always equally long."""
    (records, rest), (others, other_rest) = cover[0], server[0]
    return (
        len(records) == len(others)
        and all(a[::2] == b[::2] and abs(a[1] - b[1]) <= 3 for a, b in zip(records, others))
        and rest == other_rest
        and cover[1] == server[1]
        and abs(cover[2] - server[2]) < TOO_LATE
    )


def ask(port, steps):
    started, answer, end = time.monotonic(), b"", "nothing"
    with socket.create_connection(("127.0.0.1", port), timeout=LIMIT) as sock:
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        try:
            for step in steps:
                if step is FIN:
                    sock.shutdown(socket.SHUT_WR)
                elif isinstance(step, bytes):
                    sock.sendall(step)
                else:
                    time.sleep(step)
            while data := sock.recv(65536):
                answer += data
            end = "FIN"
        except ConnectionError:
            end = "reset"
        except TimeoutError:
            pass
    return shape(answer), end, time.monotonic() - started


answers = {}


def compare(name, port):
    try:
        answers[name, port] = ask(port, PROBES[name])
    except OSError as error:
        answers[name, port] = (([], b""), str(error), 0.0)


threads = [threading.Thread(target=compare, args=(name, port)) for name in PROBES for port in PORTS]
for thread in threads:
    thread.start()
for thread in threads:
    thread.join()
different = 0
for name in PROBES:
    cover, server = (answers[name, port] for port in PORTS)
    if not alike(cover, server):
        different += 1
        print(f"{name}:\n  cover:  {cover}\n  server: {server}")
print(f"{len(PROBES) - different} of {len(PROBES)} openings end as at the cover")
sys.exit(different != 0)
