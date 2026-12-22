#!/usr/bin/env bash
# Runs tests/e2e/run.sh inside the UML guest built by build.sh.
#   UML_DIR  as in build.sh        BIN      server binary (default target/release/reality-ktls)
#   KERNEL=0 pass --no-kernel-tls  BIG_MB   download size in MiB (default 64; UML is slow)
# Results: $UML_DIR/guest.log. Exit status is the e2e failure count.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd); ROOT=$(cd "$HERE/../.." && pwd)
# Private per-user directory, not a shared /tmp path: the kernel found here is
# executed as this user, so another local user must not be able to plant one.
UML_DIR=${UML_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}/reality-ktls/uml}; KVER=${KVER:-6.8.12}
case "$UML_DIR" in /*) ;; *) UML_DIR="$PWD/$UML_DIR" ;; esac
BIN=${BIN:-$ROOT/target/release/reality-ktls}; BIG_MB=${BIG_MB:-64}
case "$BIN" in /*) ;; *) BIN="$PWD/$BIN" ;; esac
CLIENT_BIN=${CLIENT_BIN:-$BIN}
case "$CLIENT_BIN" in /*) ;; *) CLIENT_BIN="$PWD/$CLIENT_BIN" ;; esac
NATIVE_ONLY=${NATIVE_ONLY:-0}
# Forward an explicit Xray path: the guest inherits only PATH, so a binary
# outside it would silently make the e2e fall back to whatever is on PATH.
XRAY=${XRAY:-$(command -v xray || true)}
if [ -n "$XRAY" ]; then case "$XRAY" in /*) ;; *) XRAY="$PWD/$XRAY" ;; esac; fi
KERNEL_BIN="$UML_DIR/linux-$KVER/linux"
[ -f "$KERNEL_BIN" ] || { echo "no kernel at $KERNEL_BIN (run tests/uml/build.sh)"; exit 2; }
[ -O "$KERNEL_BIN" ] || { echo "refusing $KERNEL_BIN: not owned by $(id -un)"; exit 2; }
if [ -n "$(find "$(dirname "$KERNEL_BIN")" -maxdepth 0 \( -perm -002 -o -perm -020 \) 2>/dev/null)" ]; then
  echo "refusing $KERNEL_BIN: its directory is group- or world-writable"; exit 2
fi
if [ "${KERNEL:-1}" = 1 ]; then ARGS=""; EXPECT=1; else ARGS="--no-kernel-tls"; EXPECT=0; fi
rm -rf "$UML_DIR/work" "$UML_DIR/home" "$UML_DIR/guest.log"; mkdir -p "$UML_DIR/home"
timeout "${TIMEOUT:-1800}" "$UML_DIR/linux-$KVER/linux" mem=1G root=/dev/root rootfstype=hostfs rootflags=/ rw \
  init="$HERE/guest-init.sh" con=null ssl=null con0=null,fd:1 \
  RK_ROOT="$ROOT" RK_WORK="$UML_DIR/work" RK_LOG="$UML_DIR/guest.log" RK_HOME="$UML_DIR/home" \
  RK_UID="$(id -u)" RK_GID="$(id -g)" RK_BIN="$BIN" RK_CLIENT_BIN="$CLIENT_BIN" RK_NATIVE_ONLY="$NATIVE_ONLY" \
  RK_BIG_MB="$BIG_MB" RK_ARGS="$ARGS" RK_EXPECT="$EXPECT" \
  RK_XRAY="$XRAY" \
  > "$UML_DIR/console.log" 2>&1 || true
if [ ! -f "$UML_DIR/guest.log" ]; then
  echo "guest.log was not created; console output:" >&2
  tail -n 60 "$UML_DIR/console.log" >&2 || true
  exit 1
fi
grep -vE "^PASS" "$UML_DIR/guest.log" || true
echo "passes: $(grep -c '^PASS' "$UML_DIR/guest.log" || true)"
grep -q "^EXIT=0$" "$UML_DIR/guest.log"
