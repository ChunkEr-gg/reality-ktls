#!/bin/sh
set -eu
here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
out=${1:-"$here/../target/release/reality-sing-box"}
case "$out" in /*) ;; *) out="$PWD/$out" ;; esac
if [ -d "$out" ]; then
    echo "Desktop core output is a directory: $out" >&2
    exit 1
fi
# The build runs inside the extracted tree. Keep cleanup and Go's own
# temporary files relative to the directory from which we were invoked.
case "${TMPDIR:-/tmp}" in /*) ;; *) export TMPDIR="$PWD/$TMPDIR" ;; esac
trap 'exit 1' INT TERM HUP
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
curl --disable -fsSL --retry 3 --connect-timeout 15 --max-time 300 \
    https://codeload.github.com/SagerNet/sing-box/tar.gz/refs/tags/v1.14.4 -o "$work/source.tgz"
if command -v sha256sum >/dev/null 2>&1; then
    (cd "$work" && echo '0958ccd23b1ea9a141d715d15478b1e040fd04bcca19d8ff5529636b1b753e18  source.tgz' | sha256sum -c -)
else
    (cd "$work" && echo '0958ccd23b1ea9a141d715d15478b1e040fd04bcca19d8ff5529636b1b753e18  source.tgz' | shasum -a 256 -c -)
fi
tar xf "$work/source.tgz" -C "$work" --strip-components=1
cd "$work"
patch -p1 < "$here/desktop.patch"
parent=$(dirname -- "$out")
mkdir -p -- "$parent"
# Publish by rename on the output filesystem. Only remove directories
# created by this invocation, including when interrupted.
stage=$(mktemp -d -- "$parent/.reality-sing-box.XXXXXXXX")
trap 'rm -rf -- "$work" "$stage"' EXIT
# A temporary directory inside another Go workspace or Git checkout must
# not change the archive's dependencies or stamp that checkout's revision.
GOWORK=off go build -trimpath -buildvcs=false -mod=readonly -tags with_utls -o "$stage/core" ./cmd/sing-box
mv -fT -- "$stage/core" "$out"
