#!/usr/bin/env bash
# Prepare a fresh local identity and the requested download size in the
# current test directory. No listeners are started here.
set -euo pipefail
umask 077
bin=${1:?expected the path to reality-ktls}
mb=${2:-256}
# Require a positive decimal integer that fits in a signed byte count.
if ! [[ $mb =~ ^[1-9][0-9]*$ ]] || (( ${#mb} > 13 || mb > 8796093022207 )); then
  echo "BIG_MB must be a positive integer in MiB" >&2
  exit 2
fi
bytes=$((mb * 1048576))

# run.sh supplies the native-only flag to check the ports for this mode.
here=$(cd "$(dirname "$0")" && pwd)
python3 -I "$here/preflight.py" "${@:3}" || exit 2
mkdir -p www cover nginx-tmp
work=$(mktemp -d .fixtures-XXXXXXXX)
trap 'rm -rf -- "${work:?}"' EXIT
certificate() {
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
    -keyout "$work/$1" -out "$work/$2" -days 30 -subj "/CN=$3" -addext "subjectAltName=DNS:$3" \
    2>"$work/openssl.log" || { cat "$work/openssl.log" >&2; exit 2; }
}
certificate key.pem cert.pem test.vless.local
certificate cover.key cover.pem cover.test
"$bin" generate x25519 > "$work/x25519"
for file in key.pem cert.pem cover.key cover.pem x25519; do
  mv -fT -- "$work/$file" "$file"
done

echo "COVER-SITE-OK" > "$work/index.html"
echo "hello from the reality-ktls e2e target" > "$work/small.txt"
mv -fT -- "$work/index.html" cover/index.html
mv -fT -- "$work/small.txt" www/small.txt
if [[ -L www/big.bin || ! -f www/big.bin || ! -O www/big.bin || $(stat -c %h:%s www/big.bin) != "1:$bytes" ]]; then
  head -c "$bytes" /dev/urandom > "$work/big.bin"
  mv -fT -- "$work/big.bin" www/big.bin
fi
sha256sum www/big.bin | cut -d' ' -f1 > "$work/big.sha256"
mv -fT -- "$work/big.sha256" www/big.sha256
