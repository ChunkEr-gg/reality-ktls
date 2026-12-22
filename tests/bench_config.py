"""Time offline validation and the user menu on synthetic user lists."""
import argparse
import base64
import hashlib
import os
from pathlib import Path
from statistics import median
from subprocess import DEVNULL, PIPE, run
from tempfile import TemporaryDirectory
from time import perf_counter
from uuid import UUID


def generate(path, users, menu=False):
    key = base64.urlsafe_b64encode(os.urandom(32)).rstrip(b"=").decode()
    with path.open("w") as output:
        if menu:
            print('public_address = "server.test"', file=output)
        print(f'''[reality]
private_key = "{key}"
covers = ["127.0.0.1:1"]
server_names = ["cover.test"]''', file=output)
        for i in range(1, users + 1):
            name = f"user{i}" if menu else f"user{i:08d}"
            print(f'''[[users]]
name = "{name}"
uuid = "{UUID(int=i, version=4)}"
short_id = "{i:016x}"''', file=output)


def check(binary, config):
    start = perf_counter()
    run([binary, "check", "-c", config], check=True, stdout=DEVNULL)
    return (perf_counter() - start) * 1000, None


def menu(binary, config, count, operation):
    # A terminal on stdin enables the menu. Ctrl-D cancels before adding a user.
    choice = f"{count + 1}\n" if count > 1 else ""
    script = b"3\n\x04\n0\n" if operation == "suggest" else f"2\n{choice}\n0\n".encode()
    master, slave = os.openpty()
    try:
        os.write(master, script)
        start = perf_counter()
        result = run([binary, "menu", "-c", config], stdin=slave, stdout=PIPE,
                     check=True, timeout=60, env={"PATH": ""})
        ms = (perf_counter() - start) * 1000
    finally:
        os.close(master)
        os.close(slave)
    if operation == "suggest":
        assert f"Name [user{count + 1}]".encode() in result.stdout
    else:
        assert result.stdout.count(b"vless://") == count
    return ms, hashlib.sha256(result.stdout).digest()


def benchmark(binaries, config, count, samples, operation):
    runs = {binary: [] for binary in binaries}
    original = config.read_bytes()
    outputs = set()
    # One warm-up per binary, then alternate the order of measured runs.
    for i in range(samples + 1):
        for binary in (binaries if i % 2 == 0 else reversed(binaries)):
            if operation == "check":
                ms, digest = check(binary, config)
            else:
                ms, digest = menu(binary, config, count, operation)
            assert config.read_bytes() == original, f"{binary} modified the test config"
            outputs.add(digest)
            assert len(outputs) == 1, f"{operation} output differed between runs"
            if i:
                runs[binary].append(ms)
    return {binary: median(times) for binary, times in runs.items()}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binaries", nargs="+", type=Path)
    parser.add_argument("--sizes", nargs="+", type=int, default=[10, 1000, 10000])
    parser.add_argument("--samples", type=int, default=7)
    parser.add_argument("--menu", action="store_true", help="measure add-user suggestions and everyone's links")
    args = parser.parse_args()
    if args.samples < 1 or min(args.sizes) < 1:
        parser.error("sizes and samples must be positive")
    with TemporaryDirectory() as directory:
        config = Path(directory) / "config.toml"
        binaries = [p.resolve() for p in args.binaries]
        for count in args.sizes:
            generate(config, count, args.menu)
            for operation in (["suggest", "everyone"] if args.menu else ["check"]):
                for binary, ms in benchmark(binaries, config, count, args.samples, operation).items():
                    print(f"{operation:8} {count:6} users  {ms:9.2f} ms median  {binary}", flush=True)
