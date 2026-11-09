#!/usr/bin/env bash
# Builds the fixtures for run.sh in $E2E_WORK (default tests/e2e/work):
# certificates, the nginx cover site, the download files and an x25519 pair.
#   BIN     reality-ktls binary (default: target/release/reality-ktls)
#   BIG_MB  size of the large download in MiB (default 1024)
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd); ROOT=$(cd "$HERE/../.." && pwd)
BIN=${BIN:-$ROOT/target/release/reality-ktls}
W=${E2E_WORK:-$HERE/work}; mkdir -p "$W/www" "$W/cover"
cd "$W"
SNI=test.vless.local COVER=cover.test
[ -f cert.pem ] || openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -keyout key.pem -out cert.pem -days 30 -subj "/CN=$SNI" -addext "subjectAltName=DNS:$SNI" 2>/dev/null
[ -f cover.pem ] || openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -keyout cover.key -out cover.pem -days 30 -subj "/CN=$COVER" -addext "subjectAltName=DNS:$COVER" 2>/dev/null
echo "COVER-SITE-OK" > cover/index.html
echo "hello from the reality-ktls e2e target" > www/small.txt
if [ ! -f www/big.bin ]; then head -c $((${BIG_MB:-1024}*1048576)) /dev/urandom > www/big.bin; sha256sum www/big.bin | cut -d' ' -f1 > www/big.sha256; fi
NGINX_USER=""; [ "$(id -u)" = 0 ] && NGINX_USER="user root;"
cat > nginx.conf <<EOF
$NGINX_USER worker_processes 1; pid $W/nginx.pid; error_log $W/nginx-error.log;
events {}
http {
  access_log $W/nginx-access.log;
  server { listen 127.0.0.1:18444 ssl http2; server_name $COVER;
    ssl_certificate $W/cover.pem; ssl_certificate_key $W/cover.key;
    ssl_protocols TLSv1.2 TLSv1.3; root $W/cover; }
}
EOF
[ -f x25519 ] || "$BIN" generate x25519 --json > x25519
echo "fixtures ready in $W"
