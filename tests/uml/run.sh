#!/usr/bin/env bash
# Runs tests/e2e/run.sh inside the UML guest built by build.sh.
#   UML_DIR  as in build.sh        BIN      server binary (default target/release/reality-ktls)
#   KERNEL=0 pass --no-kernel-tls  BIG_MB   download size in MiB (default 64; UML is slow)
# Logs are in $UML_DIR. Both the kernel and its guest checks must succeed.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd); ROOT=$(cd "$HERE/../.." && pwd)
# shellcheck source=tests/uml/environment.sh
source "$HERE/environment.sh"
BIN=${BIN:-$ROOT/target/release/reality-ktls}; BIG_MB=${BIG_MB:-64}
# shellcheck source=tests/e2e/size.sh
source "$HERE/../e2e/size.sh"
fixture_bytes "$BIG_MB" >/dev/null
case "$BIN" in /*) ;; *) BIN="$PWD/$BIN" ;; esac
CLIENT_BIN=${CLIENT_BIN:-$BIN}
case "$CLIENT_BIN" in /*) ;; *) CLIENT_BIN="$PWD/$CLIENT_BIN" ;; esac
NATIVE_ONLY=${NATIVE_ONLY:-0}
[[ "$NATIVE_ONLY" == [01] ]] || { echo "NATIVE_ONLY must be 0 or 1" >&2; exit 2; }
case ${KERNEL:-1} in
  1) ARGS=""; EXPECT=1 ;;
  0) ARGS="--no-kernel-tls"; EXPECT=0 ;;
  *) echo "KERNEL must be 0 or 1" >&2; exit 2 ;;
esac
# Forward an explicit Xray path: the guest inherits only PATH, so a binary
# outside it would silently make the e2e fall back to whatever is on PATH.
XRAY=${XRAY:-$(command -v xray || true)}
if [ -n "$XRAY" ]; then case "$XRAY" in /*) ;; *) XRAY="$PWD/$XRAY" ;; esac; fi
KERNEL_BIN="$UML_DIR/linux-$KVER/linux"
[ -f "$KERNEL_BIN" ] || { echo "no kernel at $KERNEL_BIN (run tests/uml/build.sh)"; exit 2; }
lock_cache --shared
check_private_path "$UML_DIR/linux-$KVER"
check_private_path "$KERNEL_BIN"
# Each run owns only its temporary tree. Never clear pre-existing work or
# home directories, and never redirect the kernel through an old log link.
run=$(mktemp -d -- "$UML_DIR/.guest-XXXXXXXX")
trap 'rm -rf -- "${run:?}"' EXIT
# UML joins its arguments with spaces and Linux parses them again. Keep
# paths and quotes out of the command line using short, private aliases.
boot=$(mktemp -d /tmp/reality-ktls-uml-XXXXXXXX)
trap 'rm -rf -- "${run:?}" "${boot:?}"' EXIT
ln -s -- "$ROOT" "$boot/root"
ln -s -- "$run" "$boot/run"
ln -s -- "$BIN" "$boot/server"
ln -s -- "$CLIENT_BIN" "$boot/client"
if [ -n "$XRAY" ]; then
  ln -s -- "$XRAY" "$boot/xray"
  XRAY=$boot/xray
fi
mkdir "$run/home"
: >"$run/guest.log"
status=0
timeout "${TIMEOUT:-1800}" "$KERNEL_BIN" mem=1G root=/dev/root rootfstype=hostfs rootflags=/ rw \
  init="$boot/root/tests/uml/guest-init.sh" con=null ssl=null con0=null,fd:1 \
  RK_ROOT="$boot/root" RK_WORK="$boot/run/work" RK_LOG="$boot/run/guest.log" RK_HOME="$boot/run/home" \
  RK_UID="$(id -u)" RK_GID="$(id -g)" RK_BIN="$boot/server" RK_CLIENT_BIN="$boot/client" RK_NATIVE_ONLY="$NATIVE_ONLY" \
  RK_BIG_MB="$BIG_MB" RK_ARGS="$ARGS" RK_EXPECT="$EXPECT" \
  RK_XRAY="$XRAY" \
  > "$run/console.log" 2>&1 || status=$?

# Inspect this run's files before publishing them. Concurrent runs cannot
# supply a successful exit marker for a crashed or timed-out kernel.
if [ "$status" -ne 0 ] || [ ! -s "$run/guest.log" ]; then
  echo "UML failed (status $status), console output follows" >&2
  tail -n 60 "$run/console.log" >&2 || true
fi
grep -vE "^PASS" "$run/guest.log" || true
echo "passes: $(grep -c '^PASS' "$run/guest.log" || true)"
if [ "$status" -eq 0 ]; then
  # A single successful summary must follow the checks and precede the
  # guest exit. poweroff can still print diagnostics after the exit marker.
  awk '
    /^PASS /   { if (summary) bad = 1; passed = 1 }
    /^FAIL /   { bad = 1 }
    /^RESULT:/ { if (!passed || summary || $0 != "RESULT: 0 failure(s)") bad = 1; summary = 1 }
    /^EXIT=/   { if (!summary || done || $0 != "EXIT=0") bad = 1; done = 1 }
    END        { exit (bad || !done) }
  ' "$run/guest.log" || status=1
fi
mv -fT -- "$run/guest.log" "$UML_DIR/guest.log"
mv -fT -- "$run/console.log" "$UML_DIR/console.log"
exit "$status"
