#!/bin/bash
# PID 1 inside the UML guest. The guest's root is the host filesystem (hostfs),
# so the host's binaries (xray, nginx, python, the server) run unchanged.
# Settings arrive as KEY=value words on the kernel command line.
if [ "$$" != 1 ] || [ -z "${RK_LOG:-}" ] || [ -z "${RK_ROOT:-}" ]; then
  echo "Run tests/uml/run.sh to boot this guest." >&2
  exit 2
fi
export PATH=/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
exec > "$RK_LOG" 2>&1
guest_error() {
  echo "$1"
  echo "EXIT=2"
  sync
  exec poweroff -f
}
mount -t proc proc /proc || guest_error "failed to mount /proc"
mount -t sysfs sys /sys || guest_error "failed to mount /sys"
# CONFIG_DEVTMPFS_MOUNT=y mounts /dev before init. Check the guest mount
# table first so we never write to the hostfs /dev on a setup failure.
if ! grep -qs ' /dev devtmpfs ' /proc/mounts; then
  mount -t devtmpfs dev /dev || guest_error "failed to mount devtmpfs on /dev"
fi
mkdir -p /dev/shm
mount -t tmpfs -o mode=1777 shm /dev/shm || guest_error "failed to mount /dev/shm"
ln -sf /proc/self/fd /dev/fd; ln -sf /proc/self/fd/0 /dev/stdin; ln -sf /proc/self/fd/1 /dev/stdout; ln -sf /proc/self/fd/2 /dev/stderr
ip link set lo up || guest_error "failed to enable loopback"
echo "guest kernel: $(uname -r)"
echo "tls_stat lines: $(grep -c . /proc/net/tls_stat 2>/dev/null || echo none)"
cd "$RK_ROOT" || guest_error "failed to enter repository"
# Not as guest root: nginx would chown its temp dirs, which hostfs refuses.
setpriv --reuid="$RK_UID" --regid="$RK_GID" --clear-groups env HOME="$RK_HOME" \
  E2E_WORK="$RK_WORK" EXPECT_KTLS="$RK_EXPECT" BIG_MB="$RK_BIG_MB" BIN="$RK_BIN" \
  CLIENT_BIN="${RK_CLIENT_BIN:-$RK_BIN}" NATIVE_ONLY="${RK_NATIVE_ONLY:-0}" ARGS="$RK_ARGS" \
  XRAY="$RK_XRAY" \
  bash tests/e2e/run.sh
echo "EXIT=$?"
sync
poweroff -f
