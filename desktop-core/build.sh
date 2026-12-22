#!/bin/sh
set -eu
here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
out=${1:-"$here/../target/release/reality-sing-box"}
case "$out" in /*) ;; *) out="$PWD/$out" ;; esac
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT INT TERM HUP
curl -fsSL https://codeload.github.com/SagerNet/sing-box/tar.gz/refs/tags/v1.14.4 -o "$work/source.tgz"
if command -v sha256sum >/dev/null 2>&1; then
    (cd "$work" && echo '0958ccd23b1ea9a141d715d15478b1e040fd04bcca19d8ff5529636b1b753e18  source.tgz' | sha256sum -c -)
else
    (cd "$work" && echo '0958ccd23b1ea9a141d715d15478b1e040fd04bcca19d8ff5529636b1b753e18  source.tgz' | shasum -a 256 -c -)
fi
tar xf "$work/source.tgz" -C "$work" --strip-components=1
cd "$work"
patch -p1 < "$here/desktop.patch"
mkdir -p "$(dirname "$out")"
tmp="$out.tmp.$$"
trap 'rm -rf "$work" "$tmp"' EXIT INT TERM HUP
go build -trimpath -tags with_utls -o "$tmp" ./cmd/sing-box
mv -f "$tmp" "$out"
