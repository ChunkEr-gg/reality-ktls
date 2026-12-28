#!/usr/bin/env bash
# reality-ktls end-to-end checks against the built-in and Xray-core clients.
# One public port carries REALITY (SNI cover.test), kTLS (SNI test.vless.local)
# and the cover fallback (anything else).
#   XRAY    Xray-core binary (default: xray on PATH)
#   BIN     server binary (default: target/release/reality-ktls)
#   CLIENT_BIN  built-in client binary (default: BIN)
#   ARGS    extra `run` flags, e.g. --no-kernel-tls
#   E2E_WORK  fixture directory (default: tests/e2e/work)
#   BIG_MB  size of the large download (default 256)
#   EXPECT_KTLS  require kernel RX, TX and splice on a verified download (0/1)
#   NATIVE_ONLY  run only the built-in client checks (no Xray needed)
set -uo pipefail
umask 077
NATIVE_ONLY=${NATIVE_ONLY:-0}
EXPECT_KTLS=${EXPECT_KTLS:-0}
[[ "$NATIVE_ONLY" == [01] ]] || { echo "NATIVE_ONLY must be 0 or 1" >&2; exit 2; }
[[ "$EXPECT_KTLS" == [01] ]] || { echo "EXPECT_KTLS must be 0 or 1" >&2; exit 2; }
HERE=$(cd "$(dirname "$0")" && pwd) || exit 2
ROOT=$(cd "$HERE/../.." && pwd) || exit 2
# Resolve relative paths before entering the fixture directory.
if [ -n "${BIN:-}" ] && [ "${BIN#/}" = "$BIN" ]; then BIN="$(pwd)/$BIN"; fi
if [ -n "${CLIENT_BIN:-}" ] && [ "${CLIENT_BIN#/}" = "$CLIENT_BIN" ]; then CLIENT_BIN="$(pwd)/$CLIENT_BIN"; fi
if [ -n "${XRAY:-}" ] && [ "${XRAY#/}" = "$XRAY" ]; then XRAY="$(pwd)/$XRAY"; fi
if [ -n "${E2E_WORK:-}" ] && [ "${E2E_WORK#/}" = "$E2E_WORK" ]; then E2E_WORK="$(pwd)/$E2E_WORK"; fi
W=${E2E_WORK:-$HERE/work}
mkdir -p -- "$W" && cd -- "$W" || exit 2
W=$PWD
# Do not rewrite another run's fixtures before detecting its busy ports.
exec 9<.
flock -n 9 || { echo "fixture directory is already in use: $W" >&2; exit 2; }
BIN=${BIN:-$ROOT/target/release/reality-ktls}
CLIENT_BIN=${CLIENT_BIN:-$BIN}
read -r -a server_args <<< "${ARGS:-}"
for binary in "$BIN" "$CLIENT_BIN"; do
  [ -x "$binary" ] || { echo "binary unavailable: $binary" >&2; exit 2; }
done
if [ "$NATIVE_ONLY" != 1 ]; then
  XRAY=${XRAY:-$(command -v xray)}; [ -x "$XRAY" ] || { echo "set XRAY"; exit 2; }
fi
RUUID=11111111-1111-4111-8111-111111111111 KUUID=2b1d4c3e-5f60-4781-92a3-b4c5d6e7f809 SID=0123456789abcdef
# Added to server.toml only at the reload step, so it proves the reload installed
# the new generation rather than just logging that it did.
CUUID=33333333-3333-4333-8333-333333333333
PORT=18443 COVER_PORT=18444

# --- fixtures -----------------------------------------------------------------
bash "$HERE/fixtures.sh" "$BIN" "${BIG_MB:-256}" "$NATIVE_ONLY" || exit 2
NGINX_USER=""; [ "$(id -u)" = 0 ] && NGINX_USER="user root;"
cat > nginx.conf <<EOF || exit 2
$NGINX_USER worker_processes 1; pid nginx.pid; error_log nginx-error.log;
events {}
http { access_log nginx-access.log;
  client_body_temp_path nginx-tmp/body; proxy_temp_path nginx-tmp/proxy; fastcgi_temp_path nginx-tmp/fcgi; uwsgi_temp_path nginx-tmp/uwsgi; scgi_temp_path nginx-tmp/scgi;
  server { listen 127.0.0.1:$COVER_PORT ssl http2; server_name cover.test;
    ssl_certificate cover.pem; ssl_certificate_key cover.key;
    ssl_protocols TLSv1.2 TLSv1.3; root cover; }
  server { listen 127.0.0.1:18446 ssl; server_name origin.test;
    ssl_certificate cert.pem; ssl_certificate_key key.pem;
    ssl_protocols TLSv1.3; root www; } }
EOF
PK=$(sed -n 's/^private_key *= *"\([^"]*\)".*/\1/p' x25519); PUB=$(sed -n 's/^public_key *= *"\([^"]*\)".*/\1/p' x25519)
OTHER_PUB=$("$BIN" generate x25519 | sed -n 's/^public_key *= *"\([^"]*\)".*/\1/p')
PIN=$(openssl x509 -in cert.pem -noout -fingerprint -sha256 | cut -d= -f2 | tr -d : | tr A-F a-f)

if [[ -z $PK || -z $PUB || -z $OTHER_PUB || ${#PIN} != 64 ]]; then
  echo "could not prepare test identities" >&2
  exit 2
fi

FAILS=0
# shellcheck source=tests/e2e/processes.sh
source "$HERE/processes.sh" || exit 2
trap 'cleanup || exit 2' EXIT
trap 'exit 1' HUP INT TERM
pass() { echo "PASS $*"; }; fail() { echo "FAIL $*"; FAILS=$((FAILS+1)); }

server_toml() { # port max_time_diff_ms with-fallback(1/0)
cat <<EOF
listen = ["127.0.0.1:$1"]
log_level = "debug"
allow_private_destinations = true
idle_timeout_secs = 60
max_handshakes = 64
handshake_timeout_ms = 5000
connect_timeout_ms = 3000

[outbound]
block = ["blocked.test", "port:18099", "127.0.0.2", "bittorrent"]
proxy = "127.0.0.1:11095"
proxy_username = "rk"
proxy_password = "e2e-secret"
via_proxy = ["port:18082"]

[reality]
private_key = "$PK"
covers = ["127.0.0.1:$COVER_PORT"]
server_names = ["cover.test"]
max_time_diff_ms = $2

[ktls]
domains = ["test.vless.local"]
cert = "cert.pem"
key = "key.pem"
EOF
[ "$3" = 1 ] && printf '\n[ktls.fallback]\nhttp1 = "127.0.0.1:18080"\n'
cat <<EOF

[[users]]
name = "alice"
uuid = "$RUUID"
short_id = "$SID"

[[users]]
name = "bob"
uuid = "$KUUID"
EOF
}
reality_out() { # tag port uuid pub sid flow
  echo "{\"tag\":\"$1\",\"protocol\":\"vless\",\"settings\":{\"vnext\":[{\"address\":\"127.0.0.1\",\"port\":$2,\"users\":[{\"id\":\"$3\",\"encryption\":\"none\",\"flow\":\"$6\"}]}]},\"streamSettings\":{\"network\":\"tcp\",\"security\":\"reality\",\"realitySettings\":{\"serverName\":\"cover.test\",\"fingerprint\":\"chrome\",\"publicKey\":\"$4\",\"shortId\":\"$5\"}}}"; }
ktls_out() { # tag port uuid flow
  echo "{\"tag\":\"$1\",\"protocol\":\"vless\",\"settings\":{\"vnext\":[{\"address\":\"127.0.0.1\",\"port\":$2,\"users\":[{\"id\":\"$3\",\"encryption\":\"none\",\"flow\":\"$4\"}]}]},\"streamSettings\":{\"network\":\"tcp\",\"security\":\"tls\",\"tlsSettings\":{\"serverName\":\"test.vless.local\",\"fingerprint\":\"chrome\",\"pinnedPeerCertSha256\":\"$PIN\"}}}"; }
xray_client() { # name socks-port outbound-json [env...]
  local name=$1 port=$2 out=$3; shift 3
  echo "{\"log\":{\"loglevel\":\"info\"},\"inbounds\":[{\"listen\":\"127.0.0.1\",\"port\":$port,\"protocol\":\"socks\",\"settings\":{\"udp\":true,\"ip\":\"127.0.0.1\"}}],\"outbounds\":[$out]}" > "xray-$name.json" || exit 2
  env "$@" "$XRAY" run -c "xray-$name.json" > "xray-$name.log" 2>&1 &
  wait_port "$port" "$!" || exit 2
}
# Comparing a command substitution alone loses the sender's exit status,
# including a transfer that fails after delivering the expected bytes.
small=$(cat www/small.txt) || exit 2
expect_small() {
  local body
  body=$("$@") && [ "$body" = "$small" ]
}
C() { curl --disable -sS --max-time 600 --noproxy '' --socks5-hostname "127.0.0.1:$1" "${@:2}"; }
count() { grep -c "$1" server.log; }
tls_stat() { [ -r /proc/net/tls_stat ] && awk '$1 ~ /^Tls(Tx|Rx)(Sw|Device)$|TlsDecryptError|TlsRxNoPadViolation/ {printf "%s=%s ",$1,$2}' /proc/net/tls_stat || echo "(no /proc/net/tls_stat)"; }
tls_stat_val() { awk -v k="$1" '$1==k {v=$2} END {printf "%.0f\n",v+0}' /proc/net/tls_stat 2>/dev/null || echo 0; }

# Only count the bulk transfer. Server startup itself probes loopback TLS.
snapshot_kernel() {
  DL0_TX=$(tls_stat_val TlsTxSw)
  DL0_RX=$(tls_stat_val TlsRxSw)
  DL0_ERRORS=$(tls_stat_val TlsDecryptError)
  DL0_NOPAD=$(tls_stat_val TlsRxNoPadViolation)
  DL_FIRST=$(( $(wc -l < server.log) + 1 ))
}
check_kernel() {
  [ "$(tls_stat_val TlsTxSw)" -gt "$DL0_TX" ] && [ "$(tls_stat_val TlsRxSw)" -gt "$DL0_RX" ] \
    && pass "kernel TLS carried the download section (TlsTxSw/TlsRxSw grew)" \
    || fail "kernel TLS counters did not grow while downloading"
  [ "$(tls_stat_val TlsDecryptError)" = "$DL0_ERRORS" ] && pass "no decryption errors during download" \
    || fail "TlsDecryptError changed during download"
  # TLS_RX_EXPECT_NO_PAD (6.0+): the kernel took the option, and the clients
  # do not pad, so no record was decrypted twice.
  if grep -qs '^TlsRxNoPadViolation' /proc/net/tls_stat; then
    # server.log only: this run's, while server-file.log may be an earlier
    # run's until the reload test below clears it.
    ! grep -qs ktls_rx_no_pad_unavailable server.log && pass "the kernel accepted TLS_RX_EXPECT_NO_PAD" \
      || fail "TLS_RX_EXPECT_NO_PAD refused: $(grep -s ktls_rx_no_pad_unavailable server.log | head -1)"
    [ "$(tls_stat_val TlsRxNoPadViolation)" = "$DL0_NOPAD" ] && pass "no padded record undid the no-pad receive path" \
      || fail "TlsRxNoPadViolation grew: $DL0_NOPAD -> $(tls_stat_val TlsRxNoPadViolation)"
  fi
  grep -q "kernel_tls=true" server.log && pass "server reports kernel_tls=true" || fail "kernel_tls not enabled in server"
  # A small request or a previous run's rotated log must not stand in for
  # this download. The server may finish logging just after curl returns.
  local size session
  size=$(stat -c %s www/big.bin)
  for _ in $(seq 1 30); do
    session=$(awk -v start="$DL_FIRST" -v size="$size" '
      NR >= start && /session path=ktls .*command=tcp .*detail=ok / {
        for (i = 1; i <= NF; i++)
          if ($i ~ /^down=/ && substr($i, 6) + 0 >= size) { print; exit }
      }' server.log)
    [ -n "$session" ] && break
    sleep 0.1
  done
  [[ $session == *ktls_tx=true* ]] && pass "a download ran with kernel TX" || fail "no download with ktls_tx=true"
  [[ $session == *ktls_rx=true* ]] && pass "a download ran with kernel RX" || fail "no download with ktls_rx=true"
  [[ $session == *splice_down=true* ]] && pass "kTLS download used splice" || fail "no spliced kTLS download"
}

# --- processes ------------------------------------------------------------------
# Run nginx as one foreground process. A stale pid file must never stop an
# unrelated nginx instance on a failed start or a port conflict.
nginx -p "$W/" -c nginx.conf -g 'daemon off; master_process off;' > nginx.log 2>&1 &
NGINX_PID=$!
wait_port "$COVER_PORT" "$NGINX_PID" && wait_port 18446 "$NGINX_PID" || {
  echo "nginx failed to start" >&2
  cat nginx.log >&2
  exit 2
}
(cd www && exec python3 -I -m http.server 18080 --bind 127.0.0.1 > "$W/http.log" 2>&1) & HTTP_PID=$!
(cd www && exec python3 -I -m http.server 18082 --bind 127.0.0.1 > "$W/http-proxied.log" 2>&1) & PROXIED_PID=$!
python3 -I "$HERE/socks5.py" 11095 rk e2e-secret > socks5.log 2>&1 & SOCKS_PID=$!
python3 -I "$HERE/udp.py" server 15353 > udp-server.log 2>&1 &
python3 -I "$HERE/tcp_echo.py" serve 18081 > tcp-echo.log 2>&1 & TCP_PID=$!
python3 -I "$HERE/https_echo.py" serve 18447 cert.pem key.pem > https-echo.log 2>&1 & HTTPS_PID=$!
server_toml $PORT 90000 1 > server.toml || exit 2
"$BIN" check -c server.toml && pass "config check" || fail "config check"
"$BIN" run -c server.toml "${server_args[@]}" > server.log 2>&1 & SERVER_PID=$!
wait_port 18080 "$HTTP_PID" && wait_port 18081 "$TCP_PID" && wait_port 18082 "$PROXIED_PID" &&
  wait_port 18447 "$HTTPS_PID" && wait_port 11095 "$SOCKS_PID" && wait_port "$PORT" "$SERVER_PID" || exit 2

# Feed the emitted links directly to the client and keep the stock Xray tests
# below as an independent implementation of the same wire protocols.
native_client() { # name socks-port link-file [client flags]
  local name=$1 port=$2 link=$3; shift 3
  "$CLIENT_BIN" client --listen "127.0.0.1:$port" --link-file "$link" "$@" > "native-$name.log" 2>&1 &
  wait_port "$port" "$!" || exit 2
}
"$BIN" share -c server.toml alice --address 127.0.0.1 | grep 'security=reality' > native-reality.link || exit 2
"$BIN" share -c server.toml bob --address 127.0.0.1 | grep 'security=tls' > native-tls.link || exit 2
sed 's/&flow=xtls-rprx-vision//' native-reality.link > native-no-vision.link || exit 2
sed 's/sid=0123456789abcdef/sid=fedcba9876543210/' native-reality.link > native-wrong-id.link || exit 2
native_client reality 11100 native-reality.link --http-listen 127.0.0.1:11105 || exit 2
wait_port 11105 "$!" || exit 2
native_client tls 11101 native-tls.link --tls-pin "$PIN" || exit 2
native_client no-vision 11102 native-no-vision.link || exit 2
native_client wrong-id 11103 native-wrong-id.link || exit 2
native_client wrong-pin 11104 native-tls.link --tls-pin "$(printf '%064d' 0)" || exit 2
native_client xudp 11106 native-reality.link --xudp || exit 2
as_browser() { sed "s/fp=[a-z]*/fp=$1/" native-reality.link; }
grep -q 'fp=chrome' native-reality.link || { echo "share does not name a browser" >&2; exit 2; }
as_browser firefox > native-firefox.link && as_browser safari > native-safari.link || exit 2
native_client firefox 11107 native-firefox.link || exit 2
native_client safari 11108 native-safari.link || exit 2
for m in reality:11100 tls:11101 no-vision:11102 firefox:11107 safari:11108; do n=${m%%:*} p=${m##*:}
  expect_small C "$p" http://localhost:18080/small.txt \
    && pass "native $n domain TCP" || fail "native $n domain TCP"
  python3 -I "$HERE/tcp_echo.py" check "$p" 18081 70000 \
    && pass "native $n large TCP first write" || fail "native $n large TCP first write"
  UDP_SIZES=0,1400,16384,33001 python3 -I "$HERE/udp.py" client "$p" 15353 > "native-udp-$n.log" 2>&1 \
    && pass "native $n plain UDP" || fail "native $n plain UDP: $(tail -2 "native-udp-$n.log")"
done
expect_small curl --disable -sS --max-time 30 --noproxy '' --proxy http://127.0.0.1:11105 http://localhost:18080/small.txt \
  && pass "native HTTP proxy forward" || fail "native HTTP proxy forward"
expect_small curl --disable -sS -k --max-time 30 --noproxy '' --proxy http://127.0.0.1:11105 https://127.0.0.1:18446/small.txt \
  && pass "native HTTP proxy CONNECT" || fail "native HTTP proxy CONNECT"
UDP_SIZES=1,512,1400,7000 python3 -I "$HERE/udp.py" client 11106 15353 > native-xudp.log 2>&1 \
  && pass "native REALITY XUDP" || fail "native REALITY XUDP: $(tail -2 native-xudp.log)"
want=$(cat www/big.sha256) || exit 2
if got=$(C 11100 -k https://127.0.0.1:18446/big.bin | sha256sum | cut -d' ' -f1) && [ "$got" = "$want" ]; then
  pass "native Vision HTTPS download integrity"
else
  fail "native Vision HTTPS download integrity"
fi
for _ in $(seq 1 30); do
  grep -q "session path=reality .*vision=true .*detail=ok splice_up=true splice_down=true" server.log && break
  sleep 0.1
done
grep -q "session path=reality .*vision=true .*detail=ok splice_up=true splice_down=true" server.log \
  && pass "native Vision Direct reached in both directions" || fail "native Vision Direct transition"
for m in wrong-id:11103 wrong-pin:11104; do n=${m%%:*} p=${m##*:}
  if C "$p" --max-time 15 -o /dev/null http://127.0.0.1:18080/small.txt 2>/dev/null; then
    fail "native $n accepted"
  else
    pass "native $n refused"
  fi
done
if [ "$NATIVE_ONLY" = 1 ]; then
  if [ "$EXPECT_KTLS" = 1 ]; then
    snapshot_kernel
    if got=$(C 11101 http://127.0.0.1:18080/big.bin | sha256sum | cut -d' ' -f1) && [ "$got" = "$want" ]; then
      pass "native kTLS download integrity"
    else
      fail "native kTLS download integrity"
    fi
    check_kernel
  fi
  body=$(curl --disable -sS -k --noproxy '*' --max-time 10 --resolve cover.test:$PORT:127.0.0.1 https://cover.test:$PORT/) || exit 2
  [ "$body" = "COVER-SITE-OK" ] && pass "HTTPS probe with REALITY SNI gets the cover site" || fail "cover via REALITY SNI: '$body'"
  "$BIN" check-cover 127.0.0.1:$COVER_PORT --sni cover.test > check-cover.out 2>&1; rc=$?
  [ $rc != 0 ] && grep -qi "TLS 1.3" check-cover.out && grep -qi "h2" check-cover.out \
    && pass "check-cover probes the cover and fails its self-signed certificate" || fail "check-cover: rc=$rc $(cat check-cover.out)"
  "$BIN" check-cover -c server.toml 127.0.0.1:$PORT --sni cover.test > check-cover-loop.out 2>&1
  grep -q "loop back" check-cover-loop.out && pass "check-cover refuses a cover that is this server" || fail "check-cover loop: $(cat check-cover-loop.out)"
  echo "RESULT: $FAILS failure(s)"
  exit "$(( FAILS != 0 ))"
fi

echo "server: $("$BIN" version)  xray: $("$XRAY" version | head -1)"
grep -E "ready|kernel_tls" server.log | sed 's/^/  log: /'
echo "tls_stat before: $(tls_stat)"

xray_client reality 11080 "$(reality_out r $PORT $RUUID "$PUB" $SID xtls-rprx-vision)" || exit 2
xray_client ktls    11081 "$(ktls_out k $PORT $KUUID '')" || exit 2
xray_client reality-novision 11091 "$(reality_out r $PORT $RUUID "$PUB" $SID '')" || exit 2

# --- the built-in client with a REALITY server of Xray ----------------------------
cat > xray-server.json <<EOF || exit 2
{"log": {"loglevel": "info"},
 "inbounds": [{"listen": "127.0.0.1", "port": 18454, "protocol": "vless",
   "settings": {"clients": [{"id": "$RUUID", "flow": "xtls-rprx-vision"}], "decryption": "none"},
   "streamSettings": {"network": "tcp", "security": "reality", "realitySettings": {
     "dest": "127.0.0.1:$COVER_PORT", "serverNames": ["cover.test"], "privateKey": "$PK", "shortIds": ["$SID"]}}}],
 "outbounds": [{"protocol": "freedom", "settings": {"finalRules": [{"action": "allow"}]}}]}
EOF
"$XRAY" run -c xray-server.json > xray-server.log 2>&1 &
wait_port 18454 "$!" || exit 2
for m in chrome:11109 firefox:11110 safari:11112; do n=${m%%:*} p=${m##*:}
  as_browser "$n" | sed "s/:$PORT?/:18454?/" > "native-xray-$n.link" || exit 2
  native_client "xray-$n" "$p" "native-xray-$n.link" || exit 2
  expect_small C "$p" http://127.0.0.1:18080/small.txt \
    && pass "native client as $n with an Xray server" || fail "native client as $n with an Xray server"
  if got=$(C "$p" -k https://127.0.0.1:18446/big.bin | sha256sum | cut -d' ' -f1) && [ "$got" = "$want" ]; then
    pass "native client as $n with an Xray server, Vision download"
  else
    fail "native client as $n with an Xray server, Vision download"
  fi
done
# Xray lets a Vision user open UDP and XUDP without the flow, but no other Mux.
native_client xray-xudp 11113 native-xray-chrome.link --xudp || exit 2
for m in UDP:11109 XUDP:11113; do n=${m%%:*} p=${m##*:}
  UDP_SIZES=1,512,1400,7000 python3 -I "$HERE/udp.py" client "$p" 15353 > "native-xray-$n.log" 2>&1 \
    && pass "native client with an Xray server, $n" || fail "native client with an Xray server, $n: $(tail -1 "native-xray-$n.log")"
done

# --- 1. small file over IP and domain destinations --------------------------------
for m in reality:11080 ktls:11081 reality-novision:11091; do n=${m%%:*} p=${m##*:}
  expect_small C "$p" http://127.0.0.1:18080/small.txt && pass "$n small file (IPv4 dest)" || fail "$n small file (IPv4)"
  expect_small C "$p" http://localhost:18080/small.txt && pass "$n small file (domain dest)" || fail "$n small file (domain)"
done

# --- 2. first writes larger than one record --------------------------------------
for m in reality:11080 ktls:11081; do n=${m%%:*} p=${m##*:}
  for size in 3000 12000 70000; do
    r=$(python3 -I "$HERE/tcp_echo.py" check "$p" 18081 "$size" 2>&1) && [ "$r" = ok ] \
      && pass "$n ${size}-byte first write echoed" || fail "$n ${size}-byte first write: $r"
  done
done

# --- 3. big download integrity + timing -----------------------------------------
mib=$(( $(stat -c %s www/big.bin) / 1048576 ))
for m in reality:11080 ktls:11081 reality-novision:11091; do n=${m%%:*} p=${m##*:}
  if [ "$EXPECT_KTLS" = 1 ] && [ "$n" = ktls ]; then snapshot_kernel; fi
  t0=$(date +%s.%N)
  got=$(C "$p" http://127.0.0.1:18080/big.bin | sha256sum | cut -d' ' -f1) || got=
  t=$(echo "$(date +%s.%N) - $t0" | bc)
  [ "$got" = "$want" ] && pass "$n ${mib} MiB download sha256 ok (${t}s)" || fail "$n ${mib} MiB sha256 got $got"
  if [ "$EXPECT_KTLS" = 1 ] && [ "$n" = ktls ]; then check_kernel; fi
done
# Inner TLS 1.3 over Vision: the tunnel drops its outer TLS (Vision Direct)
# and the server splices raw TCP.
for m in reality:11080 ktls:11081; do n=${m%%:*} p=${m##*:}
  t0=$(date +%s.%N)
  got=$(C "$p" -k https://127.0.0.1:18446/big.bin | sha256sum | cut -d' ' -f1) || got=
  t=$(echo "$(date +%s.%N) - $t0" | bc)
  [ "$got" = "$want" ] && pass "$n ${mib} MiB HTTPS-in-tunnel sha256 ok (${t}s)" || fail "$n ${mib} MiB HTTPS-in-tunnel sha256 got $got"
done
# A GET sends very little data after the inner handshake. Send a large body
# and echo it on the same connection so both directions can exercise splice.
# The fixture sends and acknowledges a small TLS application record before
# the bulk upload so Xray can see a complete record before it switches modes.
echo_bytes=$(stat -c %s vision-echo.bin) || exit 2
want_echo=$(sha256sum vision-echo.bin | cut -d' ' -f1) || exit 2
first_line=$(( $(wc -l < server.log) + 1 ))
if got_echo=$(python3 -I "$HERE/https_echo.py" check 11080 18447 cert.pem vision-echo.bin) && [ "$got_echo" = "$want_echo" ]; then
  pass "Vision HTTPS upload and response sha256 ok"
else
  fail "Vision HTTPS echo sha256 got $got_echo"
fi
vision_echo_sessions() {
  tail -n +"$first_line" server.log | awk -v size="$echo_bytes" '
    /session path=reality .*vision=true / {
      up = down = 0
      for (i = 1; i <= NF; i++) {
        if ($i ~ /^up=/) up = substr($i, 4) + 0
        if ($i ~ /^down=/) down = substr($i, 6) + 0
      }
      if (up >= size && down >= size) { print; exit }
    }'
}
vision_spliced() { vision_echo_sessions | grep -q 'detail=ok splice_up=true splice_down=true'; }
for _ in $(seq 1 50); do
  vision_spliced && break
  sleep 0.1
done
vision_spliced && pass "Vision Direct reached: both directions spliced" \
  || fail "Vision Direct: $(vision_echo_sessions | sed -E 's/.*(up=[0-9]+ down=.*)/\1/')"
# Upload integrity (client -> server direction).
for m in reality:11080 ktls:11081; do n=${m%%:*} p=${m##*:}
  r=$(python3 -I "$HERE/tcp_echo.py" check "$p" 18081 $((32*1048576)) 2>&1) && [ "$r" = ok ] \
    && pass "$n 32 MiB echo round trip" || fail "$n 32 MiB echo: $r"
done

# --- 4. probes see the cover -------------------------------------------------------
body=$(curl --disable -sS -k --noproxy '*' --max-time 10 --resolve cover.test:$PORT:127.0.0.1 https://cover.test:$PORT/) || exit 2
[ "$body" = "COVER-SITE-OK" ] && pass "HTTPS probe with REALITY SNI gets the cover site" || fail "cover via REALITY SNI: '$body'"
subj=$(echo | openssl s_client -connect 127.0.0.1:$PORT -servername cover.test 2>/dev/null | openssl x509 -noout -subject 2>/dev/null)
[ "$subj" = "$(openssl x509 -in cover.pem -noout -subject)" ] && pass "TLS probe gets the cover certificate" || fail "cover cert: '$subj'"
body=$(curl --disable -sS -k --noproxy '*' --max-time 10 --resolve other.example:$PORT:127.0.0.1 https://other.example:$PORT/) || exit 2
[ "$body" = "COVER-SITE-OK" ] && pass "unknown SNI goes to the cover" || fail "unknown SNI: '$body'"
# The reply through the server must be the cover's own (nginx's "plain HTTP
# request was sent to HTTPS port" page), not just any answer: the local decoy
# or a kTLS fallback would answer too. Date differs; nothing else may.
plain_get() { printf 'GET / HTTP/1.0\r\n\r\n' | timeout 5 bash -c "exec 3<>/dev/tcp/127.0.0.1/$1; cat >&3; cat <&3" | tr -d '\r' | grep -v '^Date:'; }
direct=$(plain_get $COVER_PORT); r=$(plain_get $PORT)
[ -n "$r" ] && [ "$r" = "$direct" ] && echo "$r" | grep -q 'plain HTTP request was sent to HTTPS port' \
  && pass "plain HTTP to the port is spliced to the cover ($(echo "$r" | head -1))" \
  || fail "plain HTTP probe: '$(echo "$r" | head -1)' vs the cover's '$(echo "$direct" | head -1)'"
r=$(curl --disable -sS --noproxy '*' --max-time 5 -o /dev/null -w '%{http_version}' --http2 -k --resolve cover.test:$PORT:127.0.0.1 https://cover.test:$PORT/ 2>&1) || exit 2
[ "$r" = 2 ] && pass "cover negotiates h2 through the REALITY port" || fail "cover h2: $r"

# --- 5. REALITY negatives ----------------------------------------------------------
reality_negative() { # name port outbound
  xray_client "$1" "$2" "$3"
  if C "$2" --max-time 15 -o /dev/null http://127.0.0.1:18080/small.txt 2>/dev/null; then fail "$1: request succeeded"; return; fi
  sleep 0.5
  if grep -q "x509: certificate signed by unknown authority" "xray-$1.log"; then pass "$1: refused, client was handed the cover certificate"
  else fail "$1: no cover evidence: $(grep -o 'failed to process outbound traffic.*' "xray-$1.log" | head -1)"; fi
}
reality_negative wrong-shortid 11082 "$(reality_out r $PORT $RUUID "$PUB" fedcba9876543210 xtls-rprx-vision)"
reality_negative wrong-key     11083 "$(reality_out r $PORT $RUUID "$OTHER_PUB" $SID xtls-rprx-vision)"
xray_client wrong-uuid 11084 "$(reality_out r $PORT 22222222-2222-4222-8222-222222222222 "$PUB" $SID xtls-rprx-vision)"
rej0=$(count "rejected path=reality reason=unknown_user")
if C 11084 --max-time 15 -o /dev/null http://127.0.0.1:18080/small.txt 2>/dev/null; then fail "wrong-uuid: request succeeded"
else sleep 0.5; [ "$(count "rejected path=reality reason=unknown_user")" -gt "$rej0" ] && pass "wrong-uuid: refused inside REALITY" || fail "wrong-uuid: no rejection logged"; fi
# Stale timestamp: server clock +10 min, window 60 s.
server_toml 18453 60000 1 > server-skew.toml || exit 2
faketime -f '+10m' "$BIN" run -c server-skew.toml "${server_args[@]}" > server-skew.log 2>&1 & SKEW_PID=$!
wait_port 18453 "$SKEW_PID" || exit 2
reality_negative stale-timestamp 11085 "$(reality_out r 18453 $RUUID "$PUB" $SID xtls-rprx-vision)"
# Control: same window without skew accepts; and no fallback -> built-in 404.
server_toml 18473 60000 0 > server-window.toml || exit 2
"$BIN" run -c server-window.toml "${server_args[@]}" > server-window.log 2>&1 &
wait_port 18473 "$!" || exit 2
xray_client ctl-window 11090 "$(reality_out r 18473 $RUUID "$PUB" $SID xtls-rprx-vision)"
expect_small C 11090 http://127.0.0.1:18080/small.txt && pass "control: no skew, 60 s window accepts" || fail "control window"
r=$(curl --disable -sS -k --noproxy '*' --max-time 10 -o /dev/null -w '%{http_code} %header{server}' --resolve test.vless.local:18473:127.0.0.1 https://test.vless.local:18473/x) || exit 2
[ "$r" = "404 nginx" ] && pass "kTLS without fallback answers like nginx ($r)" || fail "built-in 404: '$r'"

# --- 6. kTLS negatives go to the fallback --------------------------------------------
ktls_negative() { # name port outbound reason
  xray_client "$1" "$2" "$3"
  local before; before=$(count "ktls_fallback reason=$4")
  got=$(C "$2" --max-time 15 http://127.0.0.1:18080/small.txt 2>&1); sleep 0.5
  [ "$got" != "$small" ] && [ "$(count "ktls_fallback reason=$4")" -gt "$before" ] && pass "$1: refused, sent to fallback ($4)" || fail "$1: got '$got'"
}
ktls_negative ktls-wrong-uuid 11086 "$(ktls_out k $PORT 22222222-2222-4222-8222-222222222222 '')" unknown_user
ktls_negative ktls-vision-flow 11087 "$(ktls_out k $PORT $KUUID xtls-rprx-vision)" vision_on_ktls
body=$(curl --disable -sS -k --noproxy '*' --max-time 10 --resolve test.vless.local:$PORT:127.0.0.1 https://test.vless.local:$PORT/small.txt) || exit 2
[ "$body" = "$small" ] && pass "plain HTTPS to the kTLS domain is served by the fallback" || fail "ktls https probe: '$body'"
short_probe() { # name bytes-python-expr reason
  local before; before=$(count "ktls_fallback reason=$3")
  python3 -c '
import socket, ssl, sys, time
c = ssl.create_default_context(); c.check_hostname = False; c.verify_mode = ssl.CERT_NONE
s = c.wrap_socket(socket.create_connection(("127.0.0.1", int(sys.argv[2]))), server_hostname="test.vless.local")
s.sendall(eval(sys.argv[1])); time.sleep(0.3)
try: s.unwrap()
except Exception: pass
time.sleep(0.3)' "$2" $PORT 2>/dev/null
  [ "$(count "ktls_fallback reason=$3")" -gt "$before" ] && pass "$1: sent to fallback ($3)" || fail "$1: no ktls_fallback reason=$3"
}
short_probe ktls-short-unknown-uuid 'b"\x00" + bytes(range(16))' incomplete_request
short_probe ktls-garbage 'b"\x07garbage-bytes-here-not-vless"' not_vless
# Logs must never carry client addresses.
grep -q "127.0.0.1:[0-9]*" <(grep -v -E "listening|dial" server.log) && fail "server log contains an address" || pass "no client addresses in server log"

# --- 7. UDP ----------------------------------------------------------------------------
for m in reality:11080 ktls:11081; do n=${m%%:*} p=${m##*:}
  UDP_SIZES=1,512,1400,4000,7000 python3 -I "$HERE/udp.py" client "$p" 15353 > "udp-$n.out" 2>&1 && pass "$n UDP over XUDP: $(tail -1 "udp-$n.out")" || fail "$n UDP XUDP: $(tail -3 "udp-$n.out")"
done
xray_client ktls-cone-off 11088 "$(ktls_out k $PORT $KUUID '')" XRAY_CONE_DISABLED=true
before=$(count "command=udp")
python3 -I "$HERE/udp.py" client 11088 15353 > udp-ktls-plain.out 2>&1 && sleep 0.5 && [ "$(count "command=udp")" -gt "$before" ] \
  && pass "kTLS UDP as VLESS command 0x02: $(tail -1 udp-ktls-plain.out)" || fail "ktls plain UDP: $(tail -3 udp-ktls-plain.out)"
grep -q "session_start path=reality.*command=mux" server.log && grep -q "session_start path=ktls.*command=mux" server.log && pass "server log shows mux (XUDP) sessions on both paths" || fail "no mux session in log"
# Mux sessions outlive the test (Xray keeps them open); the 0x02 one has ended.
grep -qE "session path=ktls user=bob command=udp vision=false secs=[0-9.]+ up=[1-9][0-9]* down=[1-9][0-9]* detail=ok" server.log \
  && pass "UDP session line counts bytes both ways" || fail "UDP session line: $(grep 'session path=.*command=udp' server.log | tail -1)"

# --- 8. reload keeps serving ---------------------------------------------------------------
# Add a user the running generation has never seen: a reload that builds but
# fails to swap the new Shared still logs "reloaded" and still serves alice, so
# only a new credential can tell the two apart.
sed -i '1i log_file = "server-file.log"' server.toml || exit 2
rm -f -- server-file.log || exit 2
cat >> server.toml <<EOF || exit 2

[[users]]
name = "carol"
uuid = "$CUUID"
EOF
jobs -pr | grep -qx "$SERVER_PID" && kill -HUP "$SERVER_PID" || exit 2
for _ in $(seq 1 100); do
  grep -qs "reloaded" server.log server-file.log && break
  sleep 0.05
done
grep -q "reloaded" server.log server-file.log && pass "SIGHUP reload" || fail "reload: $(grep reload server.log | tail -1)"
xray_client ktls-carol 11092 "$(ktls_out k $PORT $CUUID '')"
expect_small C 11092 http://127.0.0.1:18080/small.txt \
  && pass "user added by the reload is served" || fail "reload did not install the new generation"
expect_small C 11080 http://127.0.0.1:18080/small.txt && pass "serving after reload" || fail "after reload"
sleep 0.3
[ "$(stat -c %a server-file.log 2>/dev/null)" = 600 ] && pass "log_file created by the reload, mode 0600" || fail "log_file: $(ls -l server-file.log* 2>&1)"
grep -qE "^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:]{8}(\.[0-9]+)?Z .*session path=ktls user=carol command=tcp .*up=[1-9][0-9]* down=[1-9][0-9]* detail=ok" server-file.log \
  && pass "log_file carries timestamped session lines with user and bytes" || fail "log_file content: $(tail -2 server-file.log)"

# --- 9. outbound rules -----------------------------------------------------------------------
LOGS() { cat server.log server-file.log 2>/dev/null; }
blocked0=$(LOGS | grep -c "error=dial: blocked by rule")
for u in http://blocked.test:18080/ http://www.blocked.test:18080/ http://127.0.0.1:18099/ http://127.0.0.2:18080/; do
  C 11081 --max-time 10 "$u" > /dev/null 2>&1 && fail "blocked destination $u was served"
done
sleep 0.3
n=$(( $(LOGS | grep -c "error=dial: blocked by rule") - blocked0 ))
[ "$n" = 4 ] && pass "block rules refuse domain, subdomain, port and IP before dialling" || fail "block rules: $n of 4 refused"
expect_small C 11081 http://127.0.0.1:18082/small.txt && grep -q "^CONNECT 127.0.0.1:18082$" socks5.log \
  && pass "via_proxy destination went through the authenticated SOCKS5 upstream" || fail "proxy: $(cat socks5.log)"
grep -q "18080" socks5.log && fail "a direct destination went through the proxy" || pass "other destinations stay direct"
bt=$(python3 -I - 11081 18081 <<'PY'
import socket, sys
def recv_exact(sock, n):
    out = bytearray()
    while len(out) < n:
        c = sock.recv(n - len(out))
        if not c:
            break
        out += c
    return bytes(out)
s = socket.create_connection(("127.0.0.1", int(sys.argv[1])), timeout=10)
s.sendall(b"\x05\x01\x00"); recv_exact(s, 2)
s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") + int(sys.argv[2]).to_bytes(2, "big")); recv_exact(s, 10)
s.sendall(b"\x13BitTorrent protocol" + bytes(8) + bytes(40))
try:
    print("echoed" if s.recv(100) else "closed")
except OSError:
    print("closed")
PY
)
sleep 0.3
[ "$bt" = closed ] && LOGS | grep -c "error=blocked: bittorrent" > /dev/null && pass "a BitTorrent handshake ends the session" || fail "bittorrent: $bt"

# --- 10. check-cover -----------------------------------------------------------------------
"$BIN" check-cover 127.0.0.1:$COVER_PORT --sni cover.test > check-cover.out 2>&1; rc=$?
# The e2e cover is self-signed: the trust check fails, the rest is still probed.
[ $rc != 0 ] && grep -qi "TLS 1.3" check-cover.out && grep -qi "h2" check-cover.out \
  && pass "check-cover probes the cover and fails its self-signed certificate" || fail "check-cover: rc=$rc $(cat check-cover.out)"
"$BIN" check-cover -c server.toml 127.0.0.1:$PORT --sni cover.test > check-cover-loop.out 2>&1
grep -q "loop back" check-cover-loop.out && pass "check-cover refuses a cover that is this server" || fail "check-cover loop: $(cat check-cover-loop.out)"

echo "tls_stat after: $(tls_stat)"
echo "--- session summary"; LOGS | grep -oE "session path=[a-z]+ .*command=[a-z]+ vision=[a-z]+ .*detail=[a-z]+" \
  | sed -E 's/ user=[^ ]*//; s/ secs=.* detail=/ /' | sort | uniq -c
echo "RESULT: $FAILS failure(s)"
exit $FAILS
