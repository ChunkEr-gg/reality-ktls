#!/usr/bin/env python3
"""Differential Vision harness: reality-ktls versus official Xray-core.

Runs the same six scenarios through the official Xray client against two
servers with identical REALITY configuration and the same targets, captures the
server port with tcpdump, and reports per-scenario TLS-record shapes plus a
two-sample KS test against the reference.

Usage:
  harness.py --server /w/target/release/reality-ktls --label after
  harness.py --reference-only          # capture the Xray reference once
"""

import argparse
import contextlib
import json
import os
import shutil
import signal
import socket
import ssl
import struct
import subprocess
import sys
import time

REALITY_PORT = 18443
COVER_PORT = 18444
HTTPS_PORT = 18445
HTTP_PORT = 18446
ECHO_PORT = 18447
BANNER_PORT = 18448
CLOSE_PORT = 18449
SOCKS_PORT = 11080

UUID = "11111111-1111-4111-8111-111111111111"
SHORT_ID = "0123456789abcdef"
SERVER_NAME = "cover.test"
XRAY = os.environ.get("XRAY", "/opt/xray/xray")

SCENARIOS = ["a-small", "a-big", "b-http", "c-echo", "d-banner", "e-close"]
ECHO_LENGTH = 39


def run(command, **kwargs):
    return subprocess.run(command, check=True, **kwargs)


def spawn(command, log_path):
    # The child inherits its own descriptor, so closing the parent's copy once
    # Popen has started it is safe and keeps the file handle scoped.
    with open(log_path, "wb") as handle:
        return subprocess.Popen(
            command, stdout=handle, stderr=subprocess.STDOUT, start_new_session=True
        )


def stop(process):
    if process is None or process.poll() is not None:
        return
    with contextlib.suppress(ProcessLookupError):
        os.killpg(os.getpgid(process.pid), signal.SIGTERM)
    with contextlib.suppress(subprocess.TimeoutExpired):
        process.wait(timeout=5)
    if process.poll() is None:
        with contextlib.suppress(ProcessLookupError):
            os.killpg(os.getpgid(process.pid), signal.SIGKILL)


def wait_port(port, timeout=15.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        with contextlib.suppress(OSError), socket.create_connection(
            ("127.0.0.1", port), timeout=0.5
        ):
            return True
        time.sleep(0.05)
    raise SystemExit(f"port {port} never opened")


def prepare(work, shared, server_bin):
    os.makedirs(shared, exist_ok=True)
    os.makedirs(os.path.join(work, "www"), exist_ok=True)
    os.makedirs(os.path.join(work, "cover"), exist_ok=True)
    www = os.path.join(work, "www")
    with open(os.path.join(www, "small.txt"), "w", encoding="utf-8") as handle:
        handle.write("hello from the differential harness target\n")
    big = os.path.join(www, "big.bin")
    if not os.path.exists(big):
        with open(big, "wb") as handle:
            handle.write(bytes(range(256)) * (1024 * 1024 // 256))

    for name, common in (("cert", "target.test"), ("cover", SERVER_NAME)):
        shared_cert = os.path.join(shared, f"{name}.pem")
        shared_key = os.path.join(shared, f"{name}.key")
        if not os.path.exists(shared_cert):
            run(
                [
                    "openssl", "req", "-x509", "-newkey", "ec",
                    "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
                    "-keyout", shared_key, "-out", shared_cert, "-days", "30",
                    "-subj", f"/CN={common}",
                    "-addext", f"subjectAltName=DNS:{common}",
                ],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        shutil.copyfile(shared_cert, os.path.join(work, f"{name}.pem"))
        shutil.copyfile(shared_key, os.path.join(work, f"{name}.key"))

    shared_keys = os.path.join(shared, "x25519.json")
    if not os.path.exists(shared_keys):
        result = run([server_bin, "generate", "x25519", "--json"], capture_output=True, text=True)
        with open(shared_keys, "w", encoding="utf-8") as handle:
            handle.write(result.stdout)
    keys_path = os.path.join(work, "x25519.json")
    shutil.copyfile(shared_keys, keys_path)
    with open(keys_path, encoding="utf-8") as handle:
        keys = json.load(handle)
    return keys["privateKey"], keys["publicKey"]


def write_configs(work, private_key, public_key):
    ours = {
        "role": "entry",
        "listeners": [{"port": REALITY_PORT, "ip": "ipv4Only", "ipv4": "127.0.0.1"}],
        "reality": {
            "cover": f"127.0.0.1:{COVER_PORT}",
            "privateKey": private_key,
            "serverNames": [SERVER_NAME],
            "maxTimeDiffMs": 0,
        },
        "users": [{"id": UUID, "shortIds": [SHORT_ID]}],
        "routing": {"default": "direct"},
        "network": {"blockPrivate": False},
        "log": {"level": "info"},
    }
    with open(os.path.join(work, "server.json"), "w", encoding="utf-8") as handle:
        json.dump(ours, handle, indent=2)

    reference = {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {
                "listen": "127.0.0.1",
                "port": REALITY_PORT,
                "protocol": "vless",
                "settings": {
                    "clients": [{"id": UUID, "flow": "xtls-rprx-vision"}],
                    "decryption": "none",
                },
                "streamSettings": {
                    "network": "tcp",
                    "security": "reality",
                    "realitySettings": {
                        "show": False,
                        "dest": f"127.0.0.1:{COVER_PORT}",
                        "xver": 0,
                        "serverNames": [SERVER_NAME],
                        "privateKey": private_key,
                        "shortIds": [SHORT_ID],
                    },
                },
            }
        ],
        "outbounds": [
            {
                "protocol": "freedom",
                "settings": {"finalRules": [{"action": "allow"}]},
            }
        ],
    }
    with open(os.path.join(work, "xray-server.json"), "w", encoding="utf-8") as handle:
        json.dump(reference, handle, indent=2)

    client = {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {
                "listen": "127.0.0.1",
                "port": SOCKS_PORT,
                "protocol": "socks",
                "settings": {"udp": False, "ip": "127.0.0.1"},
            }
        ],
        "outbounds": [
            {
                "protocol": "vless",
                "settings": {
                    "vnext": [
                        {
                            "address": "127.0.0.1",
                            "port": REALITY_PORT,
                            "users": [
                                {"id": UUID, "encryption": "none", "flow": "xtls-rprx-vision"}
                            ],
                        }
                    ]
                },
                "streamSettings": {
                    "network": "tcp",
                    "security": "reality",
                    "realitySettings": {
                        "serverName": SERVER_NAME,
                        "fingerprint": "chrome",
                        "publicKey": public_key,
                        "shortId": SHORT_ID,
                    },
                },
            }
        ],
    }
    with open(os.path.join(work, "xray-client.json"), "w", encoding="utf-8") as handle:
        json.dump(client, handle, indent=2)


def start_nginx_cover(work):
    cover_root = os.path.join(work, "cover")
    with open(os.path.join(cover_root, "index.html"), "w", encoding="utf-8") as handle:
        handle.write("COVER-SITE-OK\n")
    conf_path = os.path.join(work, "nginx-cover.conf")
    pid_path = os.path.join(work, "nginx.pid")
    error_log = os.path.join(work, "nginx-error.log")
    user_directive = "user root;" if os.geteuid() == 0 else ""
    conf = f"""{user_directive}
worker_processes 1;
pid {pid_path};
error_log {error_log};
events {{}}
http {{
    access_log off;
    server {{
        listen 127.0.0.1:{COVER_PORT} ssl;
        server_name {SERVER_NAME};
        ssl_certificate {os.path.join(work, "cover.pem")};
        ssl_certificate_key {os.path.join(work, "cover.key")};
        ssl_protocols TLSv1.2 TLSv1.3;
        root {cover_root};
    }}
}}
"""
    with open(conf_path, "w", encoding="utf-8") as handle:
        handle.write(conf)
    run(["nginx", "-c", conf_path], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return conf_path


def stop_nginx_cover(conf_path):
    if conf_path and os.path.exists(conf_path):
        subprocess.run(
            ["nginx", "-s", "stop", "-c", conf_path],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )


def start_targets(work):
    here = os.path.dirname(os.path.abspath(__file__))
    targets = os.path.join(here, "targets.py")
    www = os.path.join(work, "www")
    nginx_conf = start_nginx_cover(work)
    specs = [
        ("https", ["https", str(HTTPS_PORT), os.path.join(work, "cert.pem"), os.path.join(work, "cert.key"), www, os.path.join(work, "https.log")]),
        ("http", ["http", str(HTTP_PORT), www, os.path.join(work, "http.log")]),
        ("echo", ["echo", str(ECHO_PORT), os.path.join(work, "echo.log")]),
        ("banner", ["banner", str(BANNER_PORT), os.path.join(work, "banner.log")]),
        ("close", ["close", str(CLOSE_PORT), os.path.join(work, "close.log")]),
    ]
    processes = []
    for name, argv in specs:
        processes.append(spawn([sys.executable, targets, *argv], os.path.join(work, f"{name}.target.log")))
    for port in (COVER_PORT, HTTPS_PORT, HTTP_PORT, ECHO_PORT, BANNER_PORT, CLOSE_PORT):
        wait_port(port)
    return processes, nginx_conf


def socks_connect(host, port):
    sock = socket.create_connection(("127.0.0.1", SOCKS_PORT), timeout=20)
    sock.sendall(b"\x05\x01\x00")
    if sock.recv(2) != b"\x05\x00":
        raise OSError("SOCKS greeting failed")
    sock.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(host) + struct.pack("!H", port))
    reply = sock.recv(4)
    if len(reply) < 4 or reply[1] != 0:
        raise OSError(f"SOCKS connect failed: {reply!r}")
    atyp = reply[3]
    if atyp == 1:
        sock.recv(4)
    elif atyp == 4:
        sock.recv(16)
    elif atyp == 3:
        sock.recv(sock.recv(1)[0])
    sock.recv(2)
    return sock


def read_all(sock):
    data = b""
    while True:
        chunk = sock.recv(65536)
        if not chunk:
            return data
        data += chunk


def read_http_response(stream):
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = stream.recv(65536)
        if not chunk:
            return data
        data += chunk
    header_bytes, rest = data.split(b"\r\n\r\n", 1)
    content_length = 0
    for line in header_bytes.split(b"\r\n")[1:]:
        if line.lower().startswith(b"content-length:"):
            content_length = int(line.split(b":", 1)[1].strip())
            break
    while len(rest) < content_length:
        chunk = stream.recv(65536)
        if not chunk:
            break
        rest += chunk
    return header_bytes + b"\r\n\r\n" + rest


def run_session(scenario):
    if scenario in ("a-small", "a-big"):
        sock = socks_connect("127.0.0.1", HTTPS_PORT)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        tls = context.wrap_socket(sock, server_hostname="target.test")
        path = "/small.txt" if scenario == "a-small" else "/big.bin"
        tls.sendall(f"GET {path} HTTP/1.1\r\nHost: target.test\r\nConnection: close\r\n\r\n".encode())
        read_http_response(tls)
        tls.close()
    elif scenario == "b-http":
        sock = socks_connect("127.0.0.1", HTTP_PORT)
        sock.sendall(b"GET /small.txt HTTP/1.1\r\nHost: target.test\r\nConnection: close\r\n\r\n")
        read_http_response(sock)
        sock.close()
    elif scenario == "c-echo":
        sock = socks_connect("127.0.0.1", ECHO_PORT)
        sock.sendall(b"x" * ECHO_LENGTH)
        received = b""
        while len(received) < ECHO_LENGTH:
            chunk = sock.recv(4096)
            if not chunk:
                break
            received += chunk
        sock.close()
    elif scenario == "d-banner":
        sock = socks_connect("127.0.0.1", BANNER_PORT)
        sock.recv(4096)
        sock.close()
    elif scenario == "e-close":
        sock = socks_connect("127.0.0.1", CLOSE_PORT)
        sock.settimeout(0.6)
        with contextlib.suppress(OSError):
            sock.recv(1)
        sock.close()
    else:
        raise SystemExit(f"unknown scenario {scenario}")


def scenario_target_log(work, scenario):
    mapping = {
        "a-small": "https.log",
        "a-big": "https.log",
        "b-http": "http.log",
        "c-echo": "echo.log",
        "d-banner": "banner.log",
        "e-close": "close.log",
    }
    return os.path.join(work, mapping[scenario])


def wait_tcpdump_ready(log_path, timeout=5.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if os.path.exists(log_path):
            with open(log_path, "rb") as handle:
                if b"listening on" in handle.read():
                    return
        time.sleep(0.02)


def capture(work, scenario, sessions, tag):
    pcap = os.path.join(work, f"{scenario}-{tag}.pcap")
    log = os.path.join(work, f"{scenario}-{tag}.tcpdump.log")
    target_log = scenario_target_log(work, scenario)
    saved_target_log = os.path.join(work, f"{scenario}-{tag}.firstwrite.log")
    with open(target_log, "w", encoding="utf-8"):
        pass
    tcpdump = spawn(
        [
            "tcpdump",
            "--immediate-mode",
            "-n",
            "-i",
            "lo",
            "-s",
            "0",
            "-U",
            "-w",
            pcap,
            f"tcp port {REALITY_PORT}",
        ],
        log,
    )
    wait_tcpdump_ready(log)
    time.sleep(0.1)
    for _ in range(sessions):
        run_session(scenario)
    time.sleep(1.5)
    stop(tcpdump)
    if os.path.exists(target_log):
        shutil.copyfile(target_log, saved_target_log)
    return pcap, saved_target_log


def main(argv):
    parser = argparse.ArgumentParser()
    parser.add_argument("--server", help="reality-ktls binary under test")
    parser.add_argument("--label", default="after")
    parser.add_argument("--sessions", type=int, default=200)
    parser.add_argument("--out", default="/w/tests/differential/results")
    parser.add_argument("--reference-only", action="store_true")
    args = parser.parse_args(argv[1:])

    if not shutil.which("tcpdump"):
        raise SystemExit("tcpdump is required")
    if not os.path.exists(XRAY):
        raise SystemExit(f"Xray binary not found at {XRAY}")

    work = os.path.join(args.out, args.label)
    reference_dir = os.path.join(args.out, "reference")
    os.makedirs(work, exist_ok=True)
    os.makedirs(reference_dir, exist_ok=True)
    server_bin = args.server or os.path.join(work, "missing-server")
    private_key, public_key = prepare(work, reference_dir, server_bin)
    write_configs(work, private_key, public_key)

    targets, nginx_conf = start_targets(work)
    client = spawn([XRAY, "run", "-c", os.path.join(work, "xray-client.json")], os.path.join(work, "xray-client.log"))
    try:
        wait_port(SOCKS_PORT)

        if not args.reference_only:
            for scenario in SCENARIOS:
                cached = os.path.join(reference_dir, f"{scenario}.pcap")
                cached_log = os.path.join(reference_dir, f"{scenario}.firstwrite.log")
                if os.path.exists(cached):
                    shutil.copyfile(cached, os.path.join(work, f"{scenario}-xray.pcap"))
                    if os.path.exists(cached_log):
                        shutil.copyfile(cached_log, os.path.join(work, f"{scenario}-xray.firstwrite.log"))
                    continue
                server = spawn([XRAY, "run", "-c", os.path.join(work, "xray-server.json")], os.path.join(work, "xray-server.log"))
                wait_port(REALITY_PORT)
                try:
                    pcap, target_log = capture(work, scenario, args.sessions, "xray")
                    shutil.copyfile(pcap, cached)
                    if os.path.exists(target_log):
                        shutil.copyfile(target_log, cached_log)
                finally:
                    stop(server)
                    time.sleep(0.3)

        if not args.reference_only:
            server = spawn([server_bin, "run", "-c", os.path.join(work, "server.json")], os.path.join(work, "server.log"))
            wait_port(REALITY_PORT)
            try:
                for scenario in SCENARIOS:
                    capture(work, scenario, args.sessions, "ours")
            finally:
                stop(server)
    finally:
        stop(client)
        for process in targets:
            stop(process)
        stop_nginx_cover(nginx_conf)

    report = os.path.join(work, "report.md")
    here = os.path.dirname(os.path.abspath(__file__))
    with open(report, "w", encoding="utf-8") as handle:
        handle.write(f"# Differential Vision report ({args.label})\n\n")
        handle.write(f"Sessions per scenario: {args.sessions}\n\n")
        for scenario in SCENARIOS:
            reference = os.path.join(work, f"{scenario}-xray.pcap")
            candidate = os.path.join(work, f"{scenario}-ours.pcap")
            ref_log = os.path.join(work, f"{scenario}-xray.firstwrite.log")
            cand_log = os.path.join(work, f"{scenario}-ours.firstwrite.log")
            if not (os.path.exists(reference) and os.path.exists(candidate)):
                continue
            cmd = [
                sys.executable, os.path.join(here, "analyze.py"),
                "--reference", reference,
                "--candidate", candidate,
                "--scenario", scenario,
            ]
            if os.path.exists(ref_log):
                cmd.extend(["--reference-target-log", ref_log])
            if os.path.exists(cand_log):
                cmd.extend(["--candidate-target-log", cand_log])
            result = run(
                cmd,
                capture_output=True,
                text=True,
            )
            handle.write(result.stdout)
    print(f"report: {report}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
