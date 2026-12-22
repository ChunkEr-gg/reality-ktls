"""Exercise the desktop window under a private Xvfb display with software GL."""

import os
from pathlib import Path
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


def exercise(server, cmd, env, check_lock):
    proc = subprocess.Popen(cmd, env=env)
    try:
        window = await_window(server, proc)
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
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()


def main():
    cmd = [Path(sys.argv[1]).resolve(), "client", "gui"]
    with tempfile.TemporaryDirectory() as home:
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
            exercise(server, cmd, env, True)
            exercise(server, cmd, env, False)
        finally:
            server.close()
    print("desktop opens, renders, rejects a duplicate, closes and reopens")


if __name__ == "__main__":
    main()
