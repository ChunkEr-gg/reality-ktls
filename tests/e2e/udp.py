"""UDP checks through a SOCKS5 proxy (UDP ASSOCIATE) -> VLESS UDP.

  udp.py server PORT
      UDP responder on 127.0.0.1:PORT. DNS queries for an A record get
      10.11.12.13 back; anything else is echoed unchanged.
  udp.py client SOCKS_PORT TARGET_PORT
      SOCKS5 client: UDP ASSOCIATE, a DNS query for test.vless.local, then
      echo datagrams of several sizes. Exits non-zero on any mismatch.
"""
import os, socket, struct, sys, time

ANSWER = bytes([10, 11, 12, 13])


def dns_reply(q):
    # Header: id, flags, qd, an, ns, ar. Answer an A query with ANSWER.
    if len(q) < 12 or q[2] & 0x80 or struct.unpack("!H", q[4:6])[0] != 1:
        return None
    end = 12
    while q[end] != 0:
        end += 1 + q[end]
    qtype, qclass = struct.unpack("!HH", q[end + 1:end + 5])
    if qtype != 1:
        return None
    question = q[12:end + 5]
    hdr = q[:2] + b"\x81\x80" + struct.pack("!HHHH", 1, 1, 0, 0)
    ans = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + ANSWER
    return hdr + question + ans


def server(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", port))
    while True:
        data, peer = s.recvfrom(65535)
        try:
            reply = dns_reply(data)
        except (IndexError, struct.error):
            reply = None
        s.sendto(reply if reply is not None else data, peer)


def recv_exact(s, n):
    b = b""
    while len(b) < n:
        c = s.recv(n - len(b))
        if not c:
            raise EOFError("socks control connection closed")
        b += c
    return b


def client(socks_port, target_port):
    ctl = socket.create_connection(("127.0.0.1", socks_port), timeout=15)
    ctl.sendall(b"\x05\x01\x00")
    assert recv_exact(ctl, 2) == b"\x05\x00", "socks auth"
    ctl.sendall(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")  # UDP ASSOCIATE
    rep = recv_exact(ctl, 4)
    assert rep[1] == 0, "UDP ASSOCIATE refused: %r" % rep
    if rep[3] == 1:
        relay = (socket.inet_ntoa(recv_exact(ctl, 4)), struct.unpack("!H", recv_exact(ctl, 2))[0])
    else:
        raise SystemExit("unexpected relay address type %d" % rep[3])
    if relay[0] == "0.0.0.0":
        relay = ("127.0.0.1", relay[1])
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.settimeout(5)
    head = b"\x00\x00\x00\x01" + socket.inet_aton("127.0.0.1") + struct.pack("!H", target_port)

    def roundtrip(payload):
        u.sendto(head + payload, relay)
        data, _ = u.recvfrom(65535)
        assert data[:3] == b"\x00\x00\x00" and data[3] == 1, "bad socks UDP header %r" % data[:10]
        return data[10:]

    qid = os.urandom(2)
    name = b"".join(bytes([len(l)]) + l for l in b"test.vless.local".split(b".")) + b"\x00"
    query = qid + b"\x01\x00" + struct.pack("!HHHH", 1, 0, 0, 0) + name + struct.pack("!HH", 1, 1)
    t = time.time()
    r = roundtrip(query)
    ms = (time.time() - t) * 1000
    assert r[:2] == qid, "DNS id mismatch"
    assert struct.unpack("!H", r[6:8])[0] == 1, "no DNS answer"
    assert r[-4:] == ANSWER, "wrong A record %r" % r[-4:]
    print("PASS UDP DNS query via SOCKS5 UDP ASSOCIATE: test.vless.local A %s (%.1f ms)"
          % (socket.inet_ntoa(r[-4:]), ms))

    sizes = [int(x) for x in os.environ.get("UDP_SIZES", "1,512,1400,8000").split(",")]
    for n in sizes:
        p = os.urandom(n)
        assert roundtrip(p) == p, "echo mismatch at %d bytes" % n
    print("PASS UDP echo of %s-byte datagrams" % "/".join(map(str, sizes)))
    ctl.close()


if __name__ == "__main__":
    if sys.argv[1] == "server":
        server(int(sys.argv[2]))
    else:
        client(int(sys.argv[2]), int(sys.argv[3]))
