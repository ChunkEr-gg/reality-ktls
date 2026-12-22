#!/bin/bash
# PID 1 inside the UML guest. The guest's root is the host filesystem (hostfs),
# so the host's binaries (xray, nginx, python, the server) run unchanged.
# Settings arrive as KEY=value words on the kernel command line.
export PATH=/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
mount -t proc proc /proc; mount -t sysfs sys /sys
if ! mount -t devtmpfs dev /dev 2>/dev/null; then
  echo "failed to mount devtmpfs on /dev" > "$RK_LOG" 2>&1 || true
  echo "EXIT=2" >> "$RK_LOG" 2>&1 || true
  sync
  poweroff -f
fi
# devtmpfs hides the hostfs /dev/shm, so it has to be created after that mount
# or the tmpfs lands nowhere and faketime's sem_open has no shared memory.
mkdir -p /dev/shm
mount -t tmpfs shm /dev/shm; chmod 1777 /dev/shm      # faketime needs sem_open
ln -sf /proc/self/fd /dev/fd; ln -sf /proc/self/fd/0 /dev/stdin; ln -sf /proc/self/fd/1 /dev/stdout; ln -sf /proc/self/fd/2 /dev/stderr
ip link set lo up
exec > "$RK_LOG" 2>&1
echo "guest kernel: $(uname -r)"
echo "tls_stat lines: $(grep -c . /proc/net/tls_stat 2>/dev/null || echo none)"
cd "$RK_ROOT"
# Not as guest root: nginx would chown its temp dirs, which hostfs refuses.
setpriv --reuid="$RK_UID" --regid="$RK_GID" --clear-groups env HOME="$RK_HOME" \
  E2E_WORK="$RK_WORK" EXPECT_KTLS="$RK_EXPECT" BIG_MB="$RK_BIG_MB" BIN="$RK_BIN" \
  CLIENT_BIN="${RK_CLIENT_BIN:-$RK_BIN}" NATIVE_ONLY="${RK_NATIVE_ONLY:-0}" ARGS="$RK_ARGS" \
  XRAY="$RK_XRAY" \
  bash tests/e2e/run.sh
echo "EXIT=$?"
sync
poweroff -f
