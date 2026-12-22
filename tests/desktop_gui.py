"""Exercise the desktop window under a private Xvfb display with software GL."""

import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time

from Xlib import X, display, protocol


def await_window(server, proc):
    root = server.screen().root
    pid = server.intern_atom("_NET_WM_PID")
    end = time.monotonic() + 30
    while time.monotonic() < end:
        if proc.poll() is not None:
            raise RuntimeError(f"desktop exited at startup ({proc.returncode})")
        for win in root.query_tree().children:
            owner = win.get_full_property(pid, X.AnyPropertyType)
            if owner is None or owner.value[0] != proc.pid:
                continue
            size = win.get_geometry()
            if size.width < 800 or size.height < 540 or win.get_attributes().map_state != X.IsViewable:
                continue
            # Wait for the first rendered frame, beyond the empty X11 surface.
            image = win.get_image(0, 0, size.width, size.height, X.ZPixmap, 0xFFFFFFFF)
            if len(set(image.data[::64])) < 4:
                continue
            print(f"rendered {size.width}x{size.height}", flush=True)
            return win
        time.sleep(0.1)
    raise TimeoutError("no rendered desktop window")


def await_proxy(proc, address):
    """Exercise the auto-started core without asking it to dial a destination."""
    end = time.monotonic() + 15
    while time.monotonic() < end:
        if proc.poll() is not None:
            raise RuntimeError(f"desktop exited before its core started ({proc.returncode})")
        try:
            conn = socket.create_connection(address, timeout=2)
        except ConnectionRefusedError:
            time.sleep(0.05)
            continue
        with conn:
            conn.sendall(b"\x05\x01\x00")
            with conn.makefile("rb") as response:
                if response.read(2) != b"\x05\x00":
                    raise RuntimeError("unexpected SOCKS5 greeting")
        return
    raise TimeoutError("desktop core did not start its listener")


def exercise(server, cmd, env, *, check_lock=False, proxy=None):
    proc = subprocess.Popen(cmd, env=env)
    try:
        window = await_window(server, proc)
        if proxy:
            await_proxy(proc, proxy)
        if check_lock:
            duplicate = subprocess.run(cmd, env=env, capture_output=True, timeout=10)
            if duplicate.returncode == 0 or b"lock the profile store" not in duplicate.stderr:
                raise RuntimeError(f"unexpected result when opening twice {duplicate!r}")
        window.send_event(
            protocol.event.ClientMessage(
                window=window,
                client_type=server.intern_atom("WM_PROTOCOLS"),
                data=(32, [server.intern_atom("WM_DELETE_WINDOW"), X.CurrentTime, 0, 0, 0]),
            )
        )
        server.flush()
        if proc.wait(timeout=10):
            raise RuntimeError(f"unclean desktop exit ({proc.returncode})")
        if proxy:
            # The worker must have released the listener before the window exits.
            with socket.create_server(proxy):
                pass
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()


def main():
    cmd = [Path(sys.argv[1]).resolve(), "client", "gui"]
    core = cmd[0].with_name("reality-sing-box")
    if not core.is_file() or not os.access(core, os.X_OK):
        raise RuntimeError(f"build the desktop core beside the client at {core}")
    with tempfile.TemporaryDirectory() as home:
        # Invalid environment paths must never select the launch directory,
        # even before a display is available.
        with tempfile.TemporaryDirectory(dir=home) as launch:
            for value in (None, "", "relative"):
                invalid = {"XDG_CONFIG_HOME": "relative"}
                if value is not None:
                    invalid["HOME"] = value
                result = subprocess.run(cmd, cwd=launch, env=invalid, capture_output=True, timeout=5)
                if result.returncode != 1 or b"absolute path" not in result.stderr or any(Path(launch).iterdir()):
                    raise RuntimeError("desktop used a relative profile directory")
        env = dict(
            os.environ,
            HOME=home,
            XDG_CONFIG_HOME=home,
            XDG_RUNTIME_DIR=home,
            LIBGL_ALWAYS_SOFTWARE="1",
            WINIT_UNIX_BACKEND="x11",
        )
        env.pop("WAYLAND_DISPLAY", None)
        server = display.Display()
        try:
            exercise(server, cmd, env, check_lock=True)
            # A valid HOME still works when XDG_CONFIG_HOME is relative.
            exercise(server, cmd, dict(env, XDG_CONFIG_HOME="relative"))
            if not (Path(home) / ".config" / "reality-ktls" / "client.lock").is_file():
                raise RuntimeError("desktop did not fall back to HOME")
            directory = Path(home) / "reality-ktls"
            with socket.create_server(("127.0.0.1", 0)) as reservation:
                proxy = reservation.getsockname()
            profile = directory / "client.toml"
            data = f'''listen = "127.0.0.1:{proxy[1]}"
[settings]
auto_start = true
tun = false
[[profiles]]
label = "Loopback"
link = "vless://11111111-1111-4111-8111-111111111111@127.0.0.1:1?security=tls&sni=server.test"
'''
            profile.write_text(data)
            profile.chmod(0o600)
            exercise(server, cmd, env, check_lock=True, proxy=proxy)
            exercise(server, cmd, env, proxy=proxy)
            if profile.read_text() != data:
                raise RuntimeError("opening the desktop changed the saved profile")
        finally:
            server.close()
    print("desktop renders, rejects duplicates, starts SOCKS5, stops and reuses the same port")


if __name__ == "__main__":
    main()
