#!/usr/bin/env bash
# Prepare a fresh local identity and the requested download size in the
# current test directory. No listeners are started here.
set -euo pipefail
umask 077
bin=${1:?expected the path to reality-ktls}
here=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=tests/e2e/size.sh
source "$here/size.sh"
bytes=$(fixture_bytes "${2:-256}")

# run.sh supplies the native-only flag to check the ports for this mode.
python3 -I "$here/preflight.py" "${@:3}" || exit 2
mkdir -p www cover nginx-tmp
work=$(mktemp -d .fixtures-XXXXXXXX)
trap 'rm -rf -- "${work:?}"' EXIT
random_fixture() {
  if ! head -c "$1" /dev/urandom > "$work/$2" || [[ $(stat -c %s "$work/$2") != "$1" ]]; then
    echo "could not prepare $1 bytes for $2" >&2
    exit 2
  fi
}

# Stage replacements before rotating the identity. A failed download
# fixture must not leave the previous config paired with different keys.
payload=www/big.bin
if [[ -L $payload || ! -f $payload || ! -O $payload || $(stat -c %h:%s "$payload") != "1:$bytes" ]]; then
  read -r blocks block_size < <(stat -f -c '%a %S' .)
  if (( (bytes - 1) / block_size >= blocks )); then
    echo "BIG_MB requires $bytes bytes, more than available in $PWD" >&2
    exit 2
  fi
  payload="$work/big.bin"
  random_fixture "$bytes" big.bin
fi
if [[ ${3:-1} == 0 ]]; then
  random_fixture $((8 * 1048576)) vision-echo.bin
fi
sha256sum "$payload" | cut -d' ' -f1 > "$work/big.sha256"
echo "COVER-SITE-OK" > "$work/index.html"
echo "hello from the reality-ktls e2e target" > "$work/small.txt"

certificate() {
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
    -keyout "$work/$1" -out "$work/$2" -days 30 -subj "/CN=$3" -addext "subjectAltName=DNS:$3" \
    2>"$work/openssl.log" || { cat "$work/openssl.log" >&2; exit 2; }
}
certificate key.pem cert.pem test.vless.local
certificate cover.key cover.pem cover.test
"$bin" generate x25519 > "$work/x25519"

mv -fT -- "$work/index.html" cover/index.html
mv -fT -- "$work/small.txt" www/small.txt
if [[ $payload != www/big.bin ]]; then
  mv -fT -- "$payload" www/big.bin
fi
mv -fT -- "$work/big.sha256" www/big.sha256
if [[ -f "$work/vision-echo.bin" ]]; then
  mv -fT -- "$work/vision-echo.bin" vision-echo.bin
fi
for file in key.pem cert.pem cover.key cover.pem x25519; do
  mv -fT -- "$work/$file" "$file"
done
