"""Check the TUN device of the client with real routes.

  tun.py BINARY

On Linux the test makes three network namespaces. One is a computer at home, and one is
the server. Between them is the rest of the world: a router whose resolver
lies, a public resolver and sites. Apps on the computer know nothing of any proxy. The
sites tell where each connection came from, so what goes through the server
and what goes around it can be told apart. In the end all routes have to be as
they were, even if the client was killed. Needs passwordless sudo or user
namespaces, and openssl.

A Mac has no namespaces, so there the client takes the real traffic. That runs
only on GitHub Actions, checks less, and sends one name through the server.
"""
import contextlib
import fcntl
import os
from pathlib import Path
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import termios
import threading
import time

from client_smoke import NAME, USER, Screen, certificate, check_tcp, check_udp_at, serve_tcp, serve_udp
from standalone import free_ports

# Not from the ranges for documentation: those count as private.
SERVER, DIRECT, SITE, BLOCKED, OFFICE = "45.0.0.10", "46.0.0.20", "47.0.0.30", "48.0.0.40", "10.9.9.9"
SERVER_V6, SITE_V6, PUBLIC = "2600:45::10", "2600:1::30", "1.1.1.1"
ROUTERS = ("192.168.1.1", "192.168.2.1")
ECHO, BULK, CLOSED = 7, 9, 81
A, TXT, AAAA = 1, 16, 28
# The resolver nearby has its own idea of where the site is.
LIES = {"site.test": "66.6.6.6", "direct.test": DIRECT, "nas.lan": ROUTERS[0], "server.test": SERVER}
TRUTH = {"site.test": SITE, "direct.test": "66.6.6.6", "blocked.test": BLOCKED, "open.test": DIRECT}
# Wants a password, which the real one here does not.
SUDO = """#!/bin/sh
if [ "$1" = -n ]; then
    echo "sudo: a password is required" >&2
    exit 1
fi
printf 'Password: ' > /dev/tty
read -r password < /dev/tty
[ "$password" = secret ] || exit 1
shift 2
exec {sudo} -n "$@"
"""


def run(*args, **options):
    return subprocess.run(args, check=True, text=True, stdout=subprocess.PIPE, **options).stdout


def ip(*args):
    return run("ip", *args)


def arrive(i):
    """Has the computer use the network of this router."""
    device = ("eth0", "wlan0")[i]
    ip("link", "set", device, "up")
    ip("addr", "replace", f"192.168.{i + 1}.5/24", "dev", device)
    ip("route", "replace", "default", "via", ROUTERS[i], "dev", device)
    if i == 0:
        ip("-6", "addr", "replace", "fd00:1::5/64", "dev", device, "nodad")
        ip("-6", "route", "replace", "default", "via", "fd00:1::1", "dev", device)


def udp(address, port):
    sock = socket.socket(socket.AF_INET6 if ":" in address else socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((address, port))
    return sock


def spawn(target, *args):
    threading.Thread(target=target, args=args, daemon=True).start()


def serve(sock, answer):
    while True:
        data, peer = sock.recvfrom(65535)
        with contextlib.suppress(OSError):
            sock.sendto(answer(data, peer), peer)


def serve_over_tcp(listener, answer):
    """Answers who asks over a connection."""
    def talk(conn, peer):
        with conn, contextlib.suppress(OSError, struct.error), conn.makefile("rb") as file:
            while True:
                size, = struct.unpack("!H", file.read(2))
                reply = answer(file.read(size), peer)
                conn.sendall(struct.pack("!H", len(reply)) + reply)

    while True:
        spawn(talk, *listener.accept())


def resolver(address, names, asked):
    """Answers with these addresses, and says who it is if asked for a text."""
    def answer(question, _):
        labels, at = [], 12
        while size := question[at]:
            labels.append(question[at + 1:at + 1 + size].decode())
            at += size + 1
        kind = struct.unpack("!H", question[at + 1:at + 3])[0]
        name = ".".join(labels)
        with asked.open("a") as log:
            log.write(f"{address} {name} {kind}\n")
        known = names.get(name)
        records = []
        if known and kind == A:
            records = [socket.inet_aton(known)]
        elif known and kind == TXT:
            records = [bytes([len(address)]) + address.encode()]
        head = question[:2] + struct.pack("!5H", 0x8180 if known else 0x8183, 1, len(records), 0, 0)
        return head + question[12:at + 5] + b"".join(
            b"\xc0\x0c" + struct.pack("!HHIH", kind, 1, 60, len(record)) + record for record in records)
    return answer


def world(asked):
    """Everything outside: tells by itself what it sees."""
    def greet(listener):
        while True:
            conn, peer = listener.accept()
            conn.sendall(f"{peer[0]}\n".encode())
            spawn(echo, conn)

    def echo(conn):
        with conn, contextlib.suppress(OSError):
            while data := conn.recv(65536):
                conn.sendall(data)

    for address, names in [(router, LIES) for router in ROUTERS] + [(PUBLIC, TRUTH)]:
        spawn(serve, udp(address, 53), resolver(address, names, asked))
        spawn(serve_over_tcp, socket.create_server((address, 53)), resolver(address, names, asked))
    for address in (DIRECT, SITE, BLOCKED, OFFICE, SITE_V6, ROUTERS[0]):
        family = socket.AF_INET6 if ":" in address else socket.AF_INET
        spawn(greet, socket.create_server((address, ECHO), family=family))
        spawn(serve_tcp, socket.create_server((address, BULK), family=family))
        spawn(serve, udp(address, ECHO), lambda data, peer: f"{peer[0]}\n".encode() + data)
    print("ready", flush=True)
    sys.stdin.read()


def way(seen):
    return "server" if seen in (SERVER, SERVER_V6) else "direct"


def reach(host, port=ECHO):
    """How a TCP connection got there."""
    with socket.create_connection((host, port), timeout=10) as sock:
        with sock.makefile("rwb") as file:
            seen = file.readline().decode().strip()
            file.write(b"hello\n")
            file.flush()
            assert file.readline() == b"hello\n"
    return way(seen)


def ask(host, size=100):
    """How a UDP datagram got there. The answer has to come from there."""
    family, _, _, _, address = socket.getaddrinfo(host, ECHO, type=socket.SOCK_DGRAM)[0]
    data = os.urandom(size)
    with socket.socket(family, socket.SOCK_DGRAM) as sock:
        sock.settimeout(5)
        for _ in range(3):
            sock.sendto(data, address)
            with contextlib.suppress(TimeoutError):
                answer, peer = sock.recvfrom(65535)
                seen, _, echoed = answer.partition(b"\n")
                assert echoed == data and peer[:2] == address[:2], (peer, address)
                return way(seen.decode())
    raise TimeoutError(f"no answer from {host}")


def tie(sock, device):
    """Has a socket use this interface, as the client does it."""
    if sys.platform == "darwin":
        ip_bound_if = 25
        sock.setsockopt(socket.IPPROTO_IP, ip_bound_if, socket.if_nametoindex(device))
    else:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, device.encode())


def packed(name, kind):
    packet = struct.pack("!6H", 77, 0x100, 1, 0, 0, 0)
    packet += b"".join(bytes([len(label)]) + label.encode() for label in name.split("."))
    return packet + b"\0" + struct.pack("!HH", kind, 1)


def questions_over_tcp(server, *questions):
    """Asks all of this at once over one connection, as `getaddrinfo` can."""
    packets = [packed(name, kind) for name, kind in questions]
    with socket.create_connection((server, 53), 5) as sock, sock.makefile("rb") as file:
        sock.sendall(b"".join(struct.pack("!H", len(packet)) + packet for packet in packets))
        return [file.read(*struct.unpack("!H", file.read(2))) for _ in packets]


def question(name, kind, server, limit=5, device=None):
    """Asks a resolver itself, as `dig` does."""
    packet = packed(name, kind)
    with udp("0.0.0.0", 0) as sock:
        if device:
            tie(sock, device)
        sock.settimeout(limit)
        sock.sendto(packet, (server, 53))
        answer, peer = sock.recvfrom(65535)
    assert peer == (server, 53) and answer[:2] == packet[:2], peer
    return answer


def eventually(check, what, limit=10):
    """Returns how long it took."""
    began = time.monotonic()
    deadline = began + limit
    while True:
        try:
            if check():
                return time.monotonic() - began
        except OSError:
            pass
        assert time.monotonic() < deadline, what
        time.sleep(0.1)


def state():
    """What the client may only borrow."""
    checks = Path("/proc/sys/net/ipv4/conf/all/rp_filter").read_text()
    # The system adds link-local routes in its own time.
    routes = [line for line in ip("-6", "route").splitlines() if not line.startswith("fe80:")]
    return ip("route"), sorted(routes), checks, Path("/etc/resolv.conf").read_text()


def helpers():
    found = []
    for process in Path("/proc").glob("[0-9]*/cmdline"):
        with contextlib.suppress(OSError):
            if b"\0tun-helper\0" in process.read_bytes():
                found.append(process.parent.name)
    return found


def end(process):
    if process.poll() is None:
        process.kill()
    process.wait(5)


def home(work, binary, pin, user):
    """The computer whose traffic the client takes."""
    asked = work / "asked"
    asked.touch()
    with contextlib.ExitStack() as stack:
        def start(*args, **options):
            process = subprocess.Popen(args, cwd=work, **options)
            stack.callback(end, process)
            return process

        def namespace():
            # It lives as long as a process in it.
            keeper = start("unshare", "-n", "cat", stdin=subprocess.PIPE)
            ours = os.readlink("/proc/self/ns/net")
            eventually(lambda: os.readlink(f"/proc/{keeper.pid}/ns/net") != ours, "no other namespace")
            enter = ["nsenter", "-t", str(keeper.pid), "-n"]
            run(*enter, "ip", "link", "set", "lo", "up")
            return str(keeper.pid), enter

        router, outside = namespace()
        far, there = namespace()
        settings = Path("/etc/resolv.conf").resolve()
        if Path("/run/systemd/resolve").exists():
            # The one of the host is not to be told about our device.
            run("mount", "-t", "tmpfs", "none", "/run/systemd")
        if not settings.exists():
            settings.parent.mkdir(parents=True)
            settings.touch()
        run("mount", "--bind", str(work / "resolv.conf"), str(settings))
        ip("link", "set", "lo", "up")
        for i, device in enumerate(("eth0", "wlan0")):
            ip("link", "add", device, "type", "veth", "peer", "name", f"router{i}", "netns", router)
            run(*outside, "ip", "addr", "add", f"{ROUTERS[i]}/24", "dev", f"router{i}")
            run(*outside, "ip", "link", "set", f"router{i}", "up")
        for address in (DIRECT, SITE, BLOCKED, OFFICE, PUBLIC):
            run(*outside, "ip", "addr", "add", f"{address}/32", "dev", "lo")
        run(*outside, "ip", "-6", "addr", "add", f"{SITE_V6}/128", "dev", "lo", "nodad")
        run(*outside, "ip", "-6", "addr", "add", "fd00:1::1/64", "dev", "router0", "nodad")
        run(*outside, "ip", "link", "add", "far", "type", "veth", "peer", "name", "eth0", "netns", far)
        for enter, device, address, address_v6 in ((outside, "far", "45.0.0.1", "2600:45::1"),
                                                   (there, "eth0", SERVER, SERVER_V6)):
            run(*enter, "ip", "addr", "add", f"{address}/24", "dev", device)
            run(*enter, "ip", "-6", "addr", "add", f"{address_v6}/64", "dev", device, "nodad")
            run(*enter, "ip", "link", "set", device, "up")
        run(*there, "ip", "route", "add", "default", "via", "45.0.0.1")
        run(*there, "ip", "-6", "route", "add", "default", "via", "2600:45::1")
        run(*outside, "sh", "-c", "echo 1 > /proc/sys/net/ipv4/ip_forward")
        arrive(0)
        # As some distributions have it.
        Path("/proc/sys/net/ipv4/conf/eth0/rp_filter").write_text("1")
        Path("/proc/sys/net/ipv4/conf/all/rp_filter").write_text("0")

        place = start(*outside, sys.executable, __file__, "--world", str(asked),
                      stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        assert place.stdout.readline() == b"ready\n"
        # Everybody has the resolver of the router but the server.
        (work / "public.conf").write_text(f"nameserver {PUBLIC}\n")
        serve = f"mount --bind {work}/public.conf /etc/resolv.conf && exec {binary} run -c {work}/server.toml"
        server = start(*there, "unshare", "-m", "sh", "-c", serve)
        eventually(lambda: socket.create_connection((SERVER, 443), 1).close() is None, "no server")
        assert reach(SITE) == reach(SITE_V6) == ask("direct.test") == "direct", "this test is broken"
        before = state()

        said = []

        def client(*options, link="link", expect=0):
            process = start(binary, "client", "--link-file", work / link, "--tls-pin", pin,
                            "--listen", "127.0.0.1:1080", "--tun", *options, stderr=subprocess.PIPE, text=True, user=user,
                            env={"PATH": os.environ["PATH"], "HOME": str(work)})
            lines = []
            for line in process.stderr:
                lines.append(line)
                if "listening" in line:
                    spawn(lambda: [(said.append(line), sys.stderr.write(line)) for line in process.stderr])
                    return process
            assert process.wait(5) and expect, lines
            return "".join(lines)

        def is_undone(limit=5):
            eventually(lambda: not helpers(), "the helper stays", limit)
            assert state() == before, (state(), before)
            assert reach(SITE) == ask(DIRECT) == "direct"

        rules = work / "routes.toml"
        rules.write_text('block = ["blocked.test", "port:23"]\ndirect = ["direct.test", "open.test", "46.0.0.0/8"]\n')
        process = client("--routes", rules)
        asked.write_text("")
        assert reach(SITE) == reach("site.test") == reach(SITE_V6) == "server"
        assert reach(DIRECT) == reach("direct.test") == reach(OFFICE) == "direct"
        assert reach("nas.lan") == "direct", "it is nearby"
        for blocked in (("blocked.test", ECHO), (SITE, 23)):
            began = time.monotonic()
            try:
                socket.create_connection(blocked, 5).close()
            except ConnectionRefusedError:
                assert time.monotonic() - began < 1
            else:
                raise AssertionError(f"{blocked} was reached")
        print("PASS TCP goes where the rules say", flush=True)

        assert ask(SITE) == ask("site.test") == ask(SITE_V6) == ask(SITE, 8000) == "server"
        assert ask(DIRECT) == ask("direct.test") == ask(OFFICE) == "direct"
        print("PASS UDP goes where the rules say", flush=True)

        assert PUBLIC.encode() in question("site.test", TXT, ROUTERS[0]), "the router must not see this"
        assert PUBLIC.encode() in question("site.test", TXT, "9.9.9.9")
        assert ROUTERS[0].encode() in question("direct.test", TXT, ROUTERS[0])
        assert question("site.test", AAAA, ROUTERS[0])[6:8] == b"\0\0", "there are no placeholders for IPv6"
        for asks in (ROUTERS[0], "198.18.0.2"):
            site, text, blocked, direct = questions_over_tcp(
                asks, ("site.test", A), ("site.test", TXT), ("blocked.test", TXT), ("direct.test", TXT))
            assert site[-4:-2] in (b"\xc6\x12", b"\xc6\x13"), f"no placeholder but {site[-4:]}"
            assert PUBLIC.encode() in text and ROUTERS[0].encode() in direct, (text, direct)
            assert blocked[3] & 15 == 3, "there is no such name"
        names = {tuple(line.split()[:2]) for line in asked.read_text().splitlines()}
        assert (PUBLIC, "site.test") in names and (ROUTERS[0], "direct.test") in names, names
        nearby = {name for address, name in names if address != PUBLIC}
        assert nearby == {"direct.test", "nas.lan"}, f"the router heard of {nearby}"
        print("PASS the resolver nearby hears only of names that go there", flush=True)

        # The device accepts at once, so only the log can say what went wrong.
        said.clear()
        with contextlib.suppress(ConnectionResetError), socket.create_connection(("site.test", CLOSED), 5) as sock:
            raise AssertionError(sock.recv(1))
        eventually(lambda: said, "a site that cannot be reached is not in the log")
        assert len(said) == 1 and f"no answer from site.test:{CLOSED}: the server hung up" in said[0], said
        print("PASS the log names a site that the server cannot reach", flush=True)

        # A Mac forbids this to programs that may not use the local network.
        forbidden = ("OUTPUT", "-o", "eth0", "-d", ROUTERS[0], "-j", "DROP")
        run("iptables", "-A", *forbidden)
        asked.write_text("")
        assert reach("open.test") == "direct"
        assert PUBLIC.encode() in question("open.test", TXT, "9.9.9.9")
        with contextlib.suppress(TimeoutError):
            raise AssertionError(question("nas.lan", A, "9.9.9.9", 1))
        run("iptables", "-D", *forbidden)
        heard = {tuple(line.split()[:2]) for line in asked.read_text().splitlines()}
        assert heard == {(PUBLIC, "open.test")}, heard
        assert reach("nas.lan") == "direct"
        print("PASS a public one is asked if that is forbidden, but not for names nearby", flush=True)

        with contextlib.ExitStack() as connections:
            many = [connections.enter_context(socket.create_connection(("site.test", ECHO), 10)) for _ in range(200)]
            for i, sock in enumerate(many):
                sock.sendall(b"%04d" % i)
            for i, sock in enumerate(many):
                sock.settimeout(10)
                assert sock.makefile("rb").read(len(SITE) + 5)[-4:] == b"%04d" % i
        for host in (SITE, SITE_V6, "direct.test"):
            began = time.monotonic()
            check_tcp(socket.create_connection((host, BULK), 10), 64 << 20)
            print(f"64 MiB there and back through {host} in {time.monotonic() - began:.2f} s", flush=True)
        print("PASS many connections, and big ones", flush=True)

        def echoes(sock):
            sock.sendall(b"hello\n")
            return b"hello\n" in sock.recv(100)

        open_ones = {host: socket.create_connection((host, ECHO), 10) for host in (SITE, DIRECT)}
        for sock in open_ones.values():
            assert sock.recv(100).endswith(b"\n")
        datagrams = socket.socket(type=socket.SOCK_DGRAM)
        datagrams.connect((SITE, ECHO))
        datagrams.settimeout(0.5)
        eventually(lambda: echoes(datagrams), "no answer to a datagram")
        # Out of reach of the router for a moment.
        ip("-4", "addr", "flush", "dev", "eth0")
        time.sleep(2.5)
        arrive(0)
        for host, sock in open_ones.items():
            assert echoes(sock), f"a short break ended the connection to {host}"
        eventually(lambda: echoes(datagrams), "a short break ended the datagrams")
        print("PASS connections outlast a short break", flush=True)

        # Off to another network, whose resolver is another one as well.
        ip("link", "set", "eth0", "down")
        ip("addr", "flush", "dev", "eth0")
        time.sleep(1.5)
        arrive(1)
        began = time.monotonic()
        for host, sock in open_ones.items():
            sock.settimeout(5)
            with contextlib.suppress(ConnectionResetError):
                raise AssertionError(f"{sock.recv(1)} from {host}")
        eventually(lambda: echoes(datagrams), "the datagrams of an app stay behind", 5)
        print(f"PASS nothing waits for the network that is gone, after {time.monotonic() - began:.1f} s", flush=True)
        took = [eventually(lambda: reach(DIRECT) == "direct", "nothing goes through the new network"),
                eventually(lambda: reach(SITE) == "server", "no way to the server through the new network", 30)]
        assert ask(DIRECT) == "direct" and ask("site.test") == "server"
        settings_before = settings.read_text()
        settings.write_text(f"nameserver {ROUTERS[1]}\n")
        eventually(lambda: PUBLIC.encode() in question("site.test", TXT, ROUTERS[1], 1),
                   "the resolver of the new network is asked past the device", 5)
        asked.write_text("")
        assert reach("site.test") == "server" and reach("direct.test") == "direct"
        eventually(lambda: ROUTERS[1].encode() in question("direct.test", TXT, ROUTERS[1]), "the old router is asked")
        nearby = {line.split()[1] for line in asked.read_text().splitlines() if not line.startswith(PUBLIC)}
        assert nearby == {"direct.test"}, f"the new router heard of {nearby}"
        settings.write_text(settings_before)
        ip("link", "set", "wlan0", "down")
        time.sleep(1.5)
        arrive(0)
        took += [eventually(lambda: reach(DIRECT) == "direct", "nothing goes through the old network"),
                 eventually(lambda: reach(SITE) == "server", "no way back", 30)]
        assert max(took) < 5, f"a new network took {took} s"
        print("PASS another network, after", *(f"{seconds:.1f}" for seconds in took), "s", flush=True)

        process.send_signal(signal.SIGINT)
        assert process.wait(10) == 0
        is_undone(1)
        print("PASS the end leaves nothing behind", flush=True)

        # Without rules of the user what is nearby is still nearby.
        process = client()
        assert reach("site.test") == reach(DIRECT) == "server"
        assert reach(OFFICE) == reach("nas.lan") == "direct"
        process.kill()
        process.wait(5)
        is_undone()
        print("PASS neither does a client that was killed", flush=True)

        process = client()
        for helper in helpers():
            run("kill", "-9", helper)
        assert reach("site.test") == "server"
        process.send_signal(signal.SIGTERM)
        process.wait(10)
        eventually(lambda: state()[:2] == before[:2], "the routes stay")
        Path("/proc/sys/net/ipv4/conf/all/rp_filter").write_text(before[2])
        is_undone()
        print("PASS the routes go away without the helper, too", flush=True)

        # The one nearby is all there is to ask for the server, and it falls
        # silent as soon as the device is there.
        process = client(link="named")
        silent = ("INPUT", "-i", "router0", "-p", "udp", "--dport", "53", "-j", "DROP")
        run(*outside, "iptables", "-A", *silent)
        with contextlib.suppress(TimeoutError):
            raise AssertionError(question("server.test", A, ROUTERS[0], 1, "eth0"))
        assert reach(SITE) == ask(SITE) == reach("site.test") == "server"
        run(*outside, "iptables", "-D", *silent)
        process.send_signal(signal.SIGINT)
        assert process.wait(10) == 0
        is_undone()
        print("PASS a silent resolver does not keep the client from its server", flush=True)

        ip("link", "add", "vpn0", "type", "dummy")
        ip("link", "set", "vpn0", "up")
        ip("route", "add", "128.0.0.0/2", "dev", "vpn0")
        busy = state()
        assert "Another VPN" in client(expect=1)
        eventually(lambda: not helpers(), "the helper stays")
        assert state() == busy
        ip("link", "del", "vpn0")
        print("PASS another VPN is left alone", flush=True)

        run("iptables", "-A", "INPUT", "-i", "northstar+", "-m", "conntrack", "--ctstate", "NEW", "-j", "DROP")
        assert "firewall" in client(expect=1)
        run("iptables", "-F", "INPUT")
        is_undone()
        print("PASS a firewall in the way is found", flush=True)

        check_screen(stack, work, binary, pin, user)
        is_undone()
        print("PASS the screen turns it on and off", flush=True)
        assert server.poll() is None and place.poll() is None


def check_screen(stack, work, binary, pin, user):
    before = state()

    def is_idle():
        # The device stays, so that it takes no other password. Only its own
        # addresses lead there.
        ours = ("198.18.0.0/15 dev northstar", "fd6e:6f72:7468::/64 dev northstar")
        v4, v6, *rest = state()
        v4 = "".join(line for line in v4.splitlines(True) if not line.startswith(ours))
        return (v4, [line for line in v6 if not line.startswith(ours)], *rest) == before and reach(SITE) == "direct"

    screen = Screen(stack, binary, "client", cwd=work, user=user, path=f"{work}/bin:{os.environ['PATH']}",
                    preexec_fn=lambda: fcntl.ioctl(0, termios.TIOCSCTTY, 0))
    screen.expect("Add profiles")
    screen.paste((work / "link").read_text())
    screen.press("\t")
    screen.paste(pin)
    screen.press("\r")
    screen.expect("Added 1 profile.")
    screen.press("\r")
    screen.expect("Running", "System     off")
    assert reach(SITE) == "direct"

    def answer(text):
        # With the rights of an administrator nobody asks.
        if user:
            asked = len(screen.output)
            screen.press("n")
            eventually(lambda: "Password: " in screen.output[asked:], "nobody asks for the password")
            # Any program of the user could take a path to the client or the helper for itself.
            listening = [line for line in Path("/proc/net/unix").read_text().splitlines()[1:]
                         if int(line.split()[3], 16) & 0x10000]
            assert not listening, listening
            screen.press(text)
        else:
            screen.press("n")

    if user:
        answer("\x03")
        screen.expect("Running", "System     off", "rights of an administrator")
        assert reach(SITE) == "direct" and state() == before
    answer("secret\r")
    screen.expect("Running", "System     all traffic (TUN)")
    assert reach("site.test") == reach(DIRECT) == "server" and reach(OFFICE) == "direct"
    # From here on it takes no password.
    screen.press("n")
    screen.expect("Running", "System     off")
    assert is_idle(), state()
    screen.press("n")
    screen.expect("Running", "System     all traffic (TUN)")
    assert reach("site.test") == "server"
    screen.press("\r")
    screen.expect("Not connected")
    assert is_idle(), state()
    screen.press("\rn")
    screen.expect("Running", "System     all traffic (TUN)")
    assert reach("site.test") == "server"
    screen.press("q")
    screen.end()


def is_helped():
    return subprocess.run(["pgrep", "-f", "client tun-helper"], stdout=subprocess.DEVNULL).returncode == 0


def settings_of_mac():
    """What the client may only borrow there."""
    def interface(family, address):
        # It fails where there is no IPv6.
        answer = subprocess.run(["route", "-n", "get", family, address], capture_output=True, text=True).stdout
        return [line.split()[1] for line in answer.splitlines() if line.strip().startswith("interface:")]

    routes = [interface(family, address) for family, address in (
        ("-inet", "1.1.1.1"), ("-inet", "129.0.0.1"), ("-inet", "193.0.0.1"), ("-inet", "198.18.0.9"),
        ("-inet6", "2606:4700::1"))]
    # The first line explains the asterisk of those that are disabled.
    services = [line for line in run("networksetup", "-listallnetworkservices").splitlines()[1:]
                if not line.startswith("*")]
    return routes, {service: run("networksetup", "-getdnsservers", service) for service in services}


def ways_out(resolvers):
    """Shows what gets past the device on a Mac. A program that may not use the
    local network hears at once that there is no route to a resolver there."""
    def connect(device):
        with socket.socket() as sock:
            tie(sock, device)
            sock.settimeout(5)
            sock.connect((PUBLIC, 443))

    routes = [line.split() for line in run("netstat", "-rn", "-f", "inet").splitlines()]
    for device in sorted({route[3] for route in routes if route[:1] == ["default"]}):
        attempts = {f"{PUBLIC}:443": connect}
        for server in dict.fromkeys((PUBLIC, *resolvers)):
            attempts[f"the resolver {server}"] = lambda device, server=server: question(
                "github.com", A, server, 2, device)
        for what, attempt in attempts.items():
            result = "yes"
            try:
                attempt(device)
            except (OSError, AssertionError) as error:
                result = repr(error)
            print(f"{what} through {device}: {result}", file=sys.stderr, flush=True)


@contextlib.contextmanager
def explained(resolvers):
    """Shows how things are when something fails: nobody can look at a Mac of
    GitHub later."""
    try:
        yield
    except BaseException:
        if sys.platform == "darwin":
            for command in ("ifconfig", "scutil --dns", "netstat -rn"):
                output = subprocess.run(command.split(), stdout=subprocess.PIPE, text=True).stdout
                print(f"$ {command}\n{output}", file=sys.stderr, flush=True)
            ways_out(resolvers)
        raise


def here(work, binary, pin, borrowed):
    """Without namespaces: the server is on this computer as well, and only
    knows where the site is."""
    tcp = socket.create_server(("127.0.0.1", 0))
    datagrams, names = udp("127.0.0.1", 0), udp("127.0.0.1", 0)
    spawn(serve_tcp, tcp)
    spawn(serve_udp, datagrams)
    spawn(serve, names, resolver("server", {"site.test": "127.0.0.1"}, work / "asked"))
    port, listen = free_ports(2)
    config = (work / "server.toml").read_text().replace(f"{SERVER}:443", f"127.0.0.1:{port}")
    config = "allow_private_destinations = true\n" + config
    (work / "server.toml").write_text(config + f'[dns]\nservers = ["127.0.0.1:{names.getsockname()[1]}"]\n')
    (work / "link").write_text(run(binary, "share", "-c", work / "server.toml", "test", "--address", "127.0.0.1"))
    # Whatever else goes on here has to go on.
    (work / "routes.toml").write_text('proxy_by_default = false\nproxy = ["site.test"]\nblock = ["blocked.test"]\n')
    resolvers = []
    if sys.platform == "darwin":
        # Ones of its own, to see that they come back.
        service = next(iter(borrowed()[1]))
        resolvers = [line.split()[1] for line in Path("/etc/resolv.conf").read_text().splitlines()
                     if line.startswith("nameserver")]
        run("sudo", "-n", "networksetup", "-setdnsservers", service, *resolvers)
    before = borrowed()

    def browse():
        """Whether the rest of the world is still there."""
        if sys.platform != "darwin":
            return
        with socket.create_connection(("github.com", 80), 10) as sock:
            sock.sendall(b"HEAD / HTTP/1.1\r\nHost: github.com\r\nConnection: close\r\n\r\n")
            assert sock.recv(5) == b"HTTP/"

    with contextlib.ExitStack() as stack, explained(resolvers):
        def start(*args, **options):
            process = subprocess.Popen([binary, *args], cwd=work, stderr=subprocess.PIPE, text=True, **options)
            stack.callback(end, process)
            for line in process.stderr:
                sys.stderr.write(line)
                if "listening" in line:
                    spawn(lambda: [sys.stderr.write(line) for line in process.stderr])
                    return process
            raise AssertionError(f"{args} ended with {process.wait(5)}")

        browse()
        start("run", "-c", work / "server.toml")

        def tun():
            return start("client", "--link-file", work / "link", "--tls-pin", pin, "--tun",
                         "--listen", f"127.0.0.1:{listen}", "--routes", work / "routes.toml",
                         env={"PATH": os.environ["PATH"], "HOME": str(work)})

        for stop in (signal.SIGTERM, signal.SIGKILL):
            client = tun()
            assert borrowed() != before
            site = ("site.test", tcp.getsockname()[1])
            check_tcp(socket.create_connection(site, 10), 16 << 20)
            address = socket.gethostbyname("site.test")
            assert address.startswith(("198.18.", "198.19.")), address
            check_udp_at((address, datagrams.getsockname()[1]))
            try:
                socket.create_connection(("blocked.test", 80), 5).close()
            except ConnectionRefusedError:
                pass
            else:
                raise AssertionError("a blocked site was reached")
            browse()
            if sys.platform == "darwin":
                ways_out(resolvers)
            client.send_signal(stop)
            client.wait(20)
            eventually(lambda: not is_helped(), "the helper stays", 20)
            assert borrowed() == before, (borrowed(), before)
            browse()
            print("PASS the TUN device until", stop.name, flush=True)

        client = tun()
        # The brackets keep this from finding itself.
        run("sudo", "-n", "pkill", "-KILL", "-f", "[c]lient tun-helper")
        eventually(lambda: not is_helped(), "the helper stays", 20)
        client.kill()
        client.wait(20)
        if sys.platform == "darwin":
            assert borrowed() != before, "nothing was left to restore"
        client = tun()
        client.terminate()
        client.wait(20)
        eventually(lambda: not is_helped(), "the helper stays", 20)
        assert borrowed() == before, (borrowed(), before)
        browse()
        print("PASS the TUN device after both were killed", flush=True)


def main():
    if sys.argv[1] == "--world":
        return world(Path(sys.argv[2]))
    if sys.argv[1] == "--home":
        work, binary, pin, user = sys.argv[2:]
        return home(Path(work), binary, pin, int(user) if user else None)
    if sys.platform == "darwin" and not os.environ.get("GITHUB_ACTIONS"):
        sys.exit("This would take all traffic of this Mac. It runs on GitHub Actions only.")
    binary = Path(sys.argv[1]).resolve()
    with tempfile.TemporaryDirectory(prefix="rk-tun-") as directory:
        work = Path(directory).resolve()
        pin = certificate(work)
        (work / "server.toml").write_text(
            f'listen = ["{SERVER}:443"]\n[ktls]\ndomains = ["{NAME}"]\n'
            f'cert = "cert.pem"\nkey = "key.pem"\n'
            f'[[users]]\nname = "test"\nuuid = "{USER}"\n')
        if sys.platform == "darwin":
            return here(work, binary, pin, settings_of_mac)
        for link, address in (("link", SERVER), ("named", "server.test")):
            (work / link).write_text(run(binary, "share", "-c", work / "server.toml", "test", "--address", address))
        settings = work / ".config/reality-ktls"
        settings.mkdir(parents=True)
        (settings / "client.toml").write_text("[settings]\ncheck_updates = false\n")
        (work / "bin").mkdir()
        (work / "bin/sudo").write_text(SUDO.replace("{sudo}", shutil.which("sudo") or ""))
        (work / "bin/sudo").chmod(0o755)
        # The network also claims a domain that is not its own.
        (work / "resolv.conf").write_text(f"nameserver {ROUTERS[0]}\nsearch lan test\n")
        inside = [sys.executable, __file__, "--home", str(work), str(binary), pin]
        # With sudo the client itself has no special rights.
        if subprocess.run(["sudo", "-n", "true"], stderr=subprocess.DEVNULL).returncode == 0:
            command = ["sudo", "-n", "unshare", "-nm", *inside, str(os.getuid())]
        else:
            command = ["unshare", "-Urnm", *inside, ""]
        sys.exit(subprocess.run(command, timeout=300).returncode)


if __name__ == "__main__":
    main()
