"""Check locally owned test paths and ports before rotating credentials."""
import os
from pathlib import Path
import socket
import stat
import sys


def check_paths():
    # Fixtures are atomically replaced. The shell and nginx also open
    # output files in place, which must not follow old links or block on FIFOs.
    for name in (".", "www", "cover", "nginx-tmp", "nginx-tmp/body", "nginx-tmp/proxy",
                 "nginx-tmp/fcgi", "nginx-tmp/uwsgi", "nginx-tmp/scgi"):
        try:
            info = Path(name).lstat()
        except FileNotFoundError:
            continue
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o022:
            raise ValueError(f"expected a directory owned and writable only by this user: {name}")
    for path in Path(".").iterdir():
        if path.suffix not in (".log", ".toml", ".json", ".link", ".out") and path.name not in (
            "nginx.pid", "nginx.conf", "vision-echo.bin"
        ):
            continue
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.getuid():
            raise ValueError(f"expected a regular output file with one link owned by this user: {path}")


def check_port(port, kind):
    # A connection probe sends traffic to an unrelated listener. Binding
    # detects both TCP and UDP conflicts without sending any packets.
    with socket.socket(socket.AF_INET, kind) as probe:
        if kind == socket.SOCK_STREAM:
            probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            probe.bind(("127.0.0.1", port))
        except OSError as error:
            protocol = "TCP" if kind == socket.SOCK_STREAM else "UDP"
            raise ValueError(f"cannot bind {protocol} port {port}: {error}") from error


def check_ports(native_only):
    for port in (18080, 18081, 18082, 11095, 18446, 18447, 18443, 18444, *range(11100, 11107)):
        check_port(port, socket.SOCK_STREAM)
    check_port(15353, socket.SOCK_DGRAM)
    if not native_only:
        for port in (18453, 18473):
            check_port(port, socket.SOCK_STREAM)
        for port in (*range(11080, 11089), 11090, 11091, 11092):
            check_port(port, socket.SOCK_STREAM)
            check_port(port, socket.SOCK_DGRAM)


if __name__ == "__main__":
    try:
        check_paths()
        if len(sys.argv) > 1:
            check_ports(native_only=sys.argv[1] == "1")
    except (OSError, ValueError) as error:
        sys.exit(f"e2e preflight: {error}")
