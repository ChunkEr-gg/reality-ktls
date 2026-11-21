#!/bin/bash
# PID 1 inside the UML guest. The guest's root is the host filesystem (hostfs),
# so the host's binaries (xray, nginx, python, the server) run unchanged.
# Settings arrive as KEY=value words on the kernel command line.
export PATH=/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
mkdir -p /dev/shm
mount -t proc proc /proc; mount -t sysfs sys /sys; mount -t devtmpfs dev /dev 2>/dev/null
mount -t tmpfs shm /dev/shm; chmod 1777 /dev/shm      # faketime needs sem_open
ln -sf /proc/self/fd /dev/fd; ln -sf /proc/self/fd/0 /dev/stdin; ln -sf /proc/self/fd/1 /dev/stdout; ln -sf /proc/self/fd/2 /dev/stderr
ip link set lo up
exec > "$RK_LOG" 2>&1
echo "guest kernel: $(uname -r)"
echo "tls_stat lines: $(grep -c . /proc/net/tls_stat 2>/dev/null || echo none)"
cd "$RK_ROOT"
# Not as guest root: nginx would chown its temp dirs, which hostfs refuses.
setpriv --reuid="$RK_UID" --regid="$RK_GID" --clear-groups env HOME="$RK_HOME" \
  E2E_WORK="$RK_WORK" EXPECT_KTLS="$RK_EXPECT" BIG_MB="$RK_BIG_MB" BIN="$RK_BIN" ARGS="$RK_ARGS" \
  bash tests/e2e/run.sh
echo "EXIT=$?"
sync
poweroff -f
