#!/usr/bin/env bash
# Runs tests/e2e/run.sh inside the UML guest built by build.sh.
#   UML_DIR  as in build.sh        BIN      server binary (default target/release/reality-ktls)
#   KERNEL=0 pass --no-kernel-tls  BIG_MB   download size in MiB (default 64; UML is slow)
# Results: $UML_DIR/guest.log. Exit status is the e2e failure count.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd); ROOT=$(cd "$HERE/../.." && pwd)
UML_DIR=${UML_DIR:-/tmp/rk-uml}; KVER=${KVER:-6.8.12}
BIN=${BIN:-$ROOT/target/release/reality-ktls}; BIG_MB=${BIG_MB:-64}
if [ "${KERNEL:-1}" = 1 ]; then ARGS=""; EXPECT=1; else ARGS="--no-kernel-tls"; EXPECT=0; fi
rm -rf "$UML_DIR/work" "$UML_DIR/home" "$UML_DIR/guest.log"; mkdir -p "$UML_DIR/home"
timeout "${TIMEOUT:-1800}" "$UML_DIR/linux-$KVER/linux" mem=1G root=/dev/root rootfstype=hostfs rootflags=/ rw \
  init="$HERE/guest-init.sh" con=null ssl=null con0=null,fd:1 \
  RK_ROOT="$ROOT" RK_WORK="$UML_DIR/work" RK_LOG="$UML_DIR/guest.log" RK_HOME="$UML_DIR/home" \
  RK_UID="$(id -u)" RK_GID="$(id -g)" RK_BIN="$BIN" RK_BIG_MB="$BIG_MB" RK_ARGS="$ARGS" RK_EXPECT="$EXPECT" \
  > "$UML_DIR/console.log" 2>&1 || true
grep -vE "^PASS" "$UML_DIR/guest.log" || true
echo "passes: $(grep -c '^PASS' "$UML_DIR/guest.log")"
grep -q "^EXIT=0$" "$UML_DIR/guest.log"
