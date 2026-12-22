"""Time the complete offline 'check' command on synthetic user lists."""
import argparse
import base64
import os
from pathlib import Path
from statistics import median
from subprocess import DEVNULL, run
from tempfile import TemporaryDirectory
from time import perf_counter
from uuid import UUID


def generate(path, users):
    key = base64.urlsafe_b64encode(os.urandom(32)).rstrip(b"=").decode()
    with path.open("w") as output:
        print(f'''[reality]
private_key = "{key}"
covers = ["127.0.0.1:1"]
server_names = ["cover.test"]''', file=output)
        for i in range(1, users + 1):
            print(f'''[[users]]
name = "user{i:08d}"
uuid = "{UUID(int=i, version=4)}"
short_id = "{i:016x}"''', file=output)


def check(binary, config):
    start = perf_counter()
    run([binary, "check", "-c", config], check=True, stdout=DEVNULL)
    return (perf_counter() - start) * 1000


def benchmark(binaries, config, samples):
    runs = {binary: [] for binary in binaries}
    for binary in binaries:
        check(binary, config)
    for i in range(samples):
        for binary in (binaries if i % 2 == 0 else reversed(binaries)):
            runs[binary].append(check(binary, config))
    return {binary: median(times) for binary, times in runs.items()}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binaries", nargs="+", type=Path)
    parser.add_argument("--sizes", nargs="+", type=int, default=[10, 1000, 10000])
    parser.add_argument("--samples", type=int, default=7)
    args = parser.parse_args()
    if args.samples < 1 or min(args.sizes) < 1:
        parser.error("sizes and samples must be positive")
    with TemporaryDirectory() as directory:
        config = Path(directory) / "config.toml"
        for count in args.sizes:
            generate(config, count)
            for binary, ms in benchmark([p.resolve() for p in args.binaries], config, args.samples).items():
                print(f"{count:6} users  {ms:9.2f} ms median  {binary}")
