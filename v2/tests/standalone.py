"""Run the single-file release in an empty directory with no helper programs on PATH."""
import contextlib
import hashlib
import http.server
import os
from pathlib import Path
import signal
import socket
import ssl
import subprocess
import sys
import tarfile
import tempfile
import threading
import time


def start(stack, *args, cwd):
    proc = subprocess.Popen(args, cwd=cwd, env={"PATH": "", "HOME": str(cwd)})
    stack.callback(stop, proc)
    return proc


def stop(proc):
    if proc.poll() is None:
        proc.terminate()
        proc.wait(timeout=10)


def wait_port(proc, port):
    for _ in range(100):
        if proc.poll() is not None:
            raise RuntimeError(f"process exited with {proc.returncode}")
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.05)
    raise TimeoutError(port)


class Origin(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"standalone round trip")


def smoke(work, archive):
    with tarfile.open(archive, "r:gz") as bundle:
        assert bundle.getnames() == ["reality-ktls"]
        member = bundle.getmember("reality-ktls")
        assert member.isfile()
        bundle.extract(member, work, filter="data")
    binary = work / "reality-ktls"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt",
                    "ec_paramgen_curve:prime256v1", "-nodes", "-keyout", "key.pem",
                    "-out", "cert.pem", "-days", "1", "-subj", "/CN=standalone.test",
                    "-addext", "subjectAltName=DNS:standalone.test"], cwd=work, check=True)
    cert = ssl.PEM_cert_to_DER_cert((work / "cert.pem").read_text())
    pin = hashlib.sha256(cert).hexdigest()
    port, socks = 19443, 19080
    config = work / "config.toml"
    def write_config(uuid, extra=""):
        config.write_text(f'''listen = ["127.0.0.1:{port}"]
{extra}
[ktls]
domains = ["standalone.test"]
cert = "cert.pem"
key = "key.pem"
[[users]]
name = "test"
uuid = "{uuid}"
''')
    user = "b831381d-6324-4d53-ad4f-8cda48b30811"
    write_config(user)
    def cli(*args):
        return subprocess.check_output([binary, *args], cwd=work, env={"PATH": "", "HOME": str(work)})
    cli("check", "-c", config)
    link = work / "profile"
    link.write_bytes(cli("share", "-c", config, "test", "--address", "127.0.0.1"))
    with contextlib.ExitStack() as stack:
        server = start(stack, binary, "run", "-c", config, "--no-kernel-tls", cwd=work)
        wait_port(server, port)
        status = subprocess.check_output(["curl", "-ksS", "--noproxy", "*", "--max-time", "4",
                                          "--resolve", f"standalone.test:{port}:127.0.0.1",
                                          "-o", os.devnull, "-w", "%{http_code}",
                                          f"https://standalone.test:{port}/"])
        assert status == b"404", status
        client = start(stack, binary, "client", "--listen", f"127.0.0.1:{socks}",
                       "--link-file", link, "--tls-pin", pin, cwd=work)
        wait_port(client, socks)
        # The HTTP server is the test destination. Only enable local egress for this loopback fixture.
        origin = stack.enter_context(http.server.HTTPServer(("127.0.0.1", 0), Origin))
        threading.Thread(target=origin.serve_forever, daemon=True).start()
        stack.callback(origin.shutdown)
        request = ["curl", "-fs", "--max-time", "3", "--noproxy", "", "--socks5-hostname",
                   f"127.0.0.1:{socks}", f"http://127.0.0.1:{origin.server_port}/"]
        assert subprocess.run(request, stdout=subprocess.PIPE).returncode != 0
        write_config(user, "allow_private_destinations = true")
        server.send_signal(signal.SIGHUP)
        for _ in range(30):
            response = subprocess.run(request, capture_output=True)
            if response.returncode == 0 and response.stdout == b"standalone round trip":
                break
            time.sleep(0.1)
        else:
            raise RuntimeError("authenticated standalone transfer failed")
        # A deferred monitoring change must still install the credential revocation.
        write_config("22222222-2222-4222-8222-222222222222",
                     'allow_private_destinations = true\nmetrics_listen = "127.0.0.1:19108"')
        server.send_signal(signal.SIGHUP)
        for _ in range(30):
            if subprocess.run(request, capture_output=True).returncode != 0:
                break
            time.sleep(0.1)
        else:
            raise RuntimeError("revoked standalone user retained access")
        wait_port(server, port)
    print("Standalone package passed userspace TLS, authenticated transfer, private egress and revocation checks.")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        smoke(Path(directory), Path(sys.argv[1]).resolve())
