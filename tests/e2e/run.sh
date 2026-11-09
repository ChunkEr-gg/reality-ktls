#!/usr/bin/env bash
# reality-ktls end-to-end checks with an Xray-core client. See README.md.
#   XRAY  Xray-core binary (required)
#   BIN   server binary (default: target/release/reality-ktls)
#   ARGS  extra server flags, e.g. --no-ktls
#   BIG   name of the download in work/www (default: big, made by setup.sh)
set -uo pipefail
HERE=$(cd "$(dirname "$0")" && pwd); ROOT=$(cd "$HERE/../.." && pwd)
W=${E2E_WORK:-$HERE/work}; cd "$W" || { echo "run setup.sh first"; exit 2; }
BIN=${BIN:-$ROOT/target/release/reality-ktls}; ARGS=${ARGS:-}
XRAY=${XRAY:?set XRAY to an Xray-core binary}
RUUID=11111111-1111-4111-8111-111111111111 KUUID=2b1d4c3e-5f60-4781-92a3-b4c5d6e7f809 SID=0123456789abcdef
PUB=$(python3 -c 'import json;print(json.load(open("x25519"))["publicKey"])')
PK=$(python3 -c 'import json;print(json.load(open("x25519"))["privateKey"])')
PIN=$(openssl x509 -in cert.pem -noout -fingerprint -sha256 | cut -d= -f2 | tr -d : | tr A-F a-f)
PIDS=(); FAILS=0
cleanup() { for p in "${PIDS[@]}"; do pkill -P "$p" 2>/dev/null; kill "$p" 2>/dev/null; done; nginx -s stop -c "$W/nginx.conf" 2>/dev/null; wait 2>/dev/null; }
trap cleanup EXIT
pass() { echo "PASS $*"; }; fail() { echo "FAIL $*"; FAILS=$((FAILS+1)); }
wait_port() { for _ in $(seq 1 100); do (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null && return 0; sleep 0.1; done; echo "port $1 never opened"; return 1; }
tls_stat() { [ -r /proc/net/tls_stat ] && awk '{printf "%s=%s ",$1,$2}' /proc/net/tls_stat || echo "(no /proc/net/tls_stat)"; }

server_json() { # port-reality port-ktls maxTimeDiffMs
cat <<EOF
{ "role": "entry",
  "listeners": [
    { "port": $1, "ip": "ipv4Only", "ipv4": "127.0.0.1" },
    { "port": $2, "ip": "ipv4Only", "ipv4": "127.0.0.1", "type": "ktls",
      "cert": "$W/cert.pem", "key": "$W/key.pem",
      "users": [{ "id": "$KUUID", "label": "ktls" }], "fallback": "127.0.0.1:18080" } ],
  "reality": { "cover": "127.0.0.1:18444", "privateKey": "$PK", "serverNames": ["cover.test"], "maxTimeDiffMs": $3 },
  "users": [ { "id": "$RUUID", "shortIds": ["$SID"] } ],
  "routing": { "default": "direct" },
  "network": { "blockPrivate": false },
  "log": { "level": "debug" } }
EOF
}
reality_out() { # tag port uuid pub sid flow
  echo "{\"tag\":\"$1\",\"protocol\":\"vless\",\"settings\":{\"vnext\":[{\"address\":\"127.0.0.1\",\"port\":$2,\"users\":[{\"id\":\"$3\",\"encryption\":\"none\",\"flow\":\"$6\"}]}]},\"streamSettings\":{\"network\":\"tcp\",\"security\":\"reality\",\"realitySettings\":{\"serverName\":\"cover.test\",\"fingerprint\":\"chrome\",\"publicKey\":\"$4\",\"shortId\":\"$5\"}}}"; }
ktls_out() { # tag port uuid flow
  echo "{\"tag\":\"$1\",\"protocol\":\"vless\",\"settings\":{\"vnext\":[{\"address\":\"127.0.0.1\",\"port\":$2,\"users\":[{\"id\":\"$3\",\"encryption\":\"none\",\"flow\":\"$4\"}]}]},\"streamSettings\":{\"network\":\"tcp\",\"security\":\"tls\",\"tlsSettings\":{\"serverName\":\"test.vless.local\",\"pinnedPeerCertSha256\":\"$PIN\"}}}"; }
xray_client() { # name socks-port outbound-json [env...]
  local name=$1 port=$2 out=$3; shift 3
  echo "{\"log\":{\"loglevel\":\"info\"},\"inbounds\":[{\"listen\":\"127.0.0.1\",\"port\":$port,\"protocol\":\"socks\",\"settings\":{\"udp\":true,\"ip\":\"127.0.0.1\"}}],\"outbounds\":[$out]}" > "xray-$name.json"
  env "$@" "$XRAY" run -c "xray-$name.json" > "xray-$name.log" 2>&1 & PIDS+=($!)
  wait_port "$port"
}
C() { curl -sS --max-time 900 --noproxy '' --socks5-hostname "127.0.0.1:$1" "${@:2}"; }

# --- ports must be free: a leftover server from an earlier run would answer --
for port in 18080 18081 18443 18444 18445 18453 18455 18463 18465 18473 18475 $(seq 11080 11090); do
  if (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null; then echo "port $port is in use; stop the old process first"; exit 2; fi
done

# --- processes ---------------------------------------------------------------
nginx -c "$W/nginx.conf"
(cd www && exec python3 -m http.server 18080 --bind 127.0.0.1 > "$W/http.log" 2>&1) & PIDS+=($!)
python3 -I "$HERE/udp.py" server 15353 > udp-server.log 2>&1 & PIDS+=($!)
python3 -I "$HERE/tcp_echo.py" serve 18081 > tcp-echo.log 2>&1 & PIDS+=($!)
server_json 18443 18445 0 > server.json
modprobe tls 2>/dev/null
"$BIN" run -c server.json $ARGS > server.log 2>&1 & SERVER_PID=$!; PIDS+=($SERVER_PID)
wait_port 18080; wait_port 18081; wait_port 18443; wait_port 18445; wait_port 18444
echo "server: $("$BIN" --version 2>/dev/null | head -1)  xray: $("$XRAY" version | head -1)"
grep -E '"event":"(listener_started|ktls_listener_ready|ktls_listener_warning)"' server.log | sed 's/^/  log: /'
echo "tls_stat before: $(tls_stat)"

xray_client reality 11080 "$(reality_out r 18443 $RUUID $PUB $SID xtls-rprx-vision)"
xray_client ktls    11081 "$(ktls_out k 18445 $KUUID '')"

# --- 1. small file, IP and domain address ------------------------------------
want=$(cat www/small.txt)
for m in reality:11080 ktls:11081; do n=${m%%:*} p=${m##*:}
  [ "$(C $p http://127.0.0.1:18080/small.txt)" = "$want" ] && pass "$n small file (IPv4 address)" || fail "$n small file (IPv4)"
  [ "$(C $p http://localhost:18080/small.txt)" = "$want" ] && pass "$n small file (domain address)" || fail "$n small file (domain)"
done

# --- 1b. a first write larger than the VLESS header read (533 bytes) ---------
# On the ktls port with kernel TLS this exercises the bytes rustls had already
# decrypted when the session moved into the kernel.
for m in reality:11080 ktls:11081; do n=${m%%:*} p=${m##*:}
  for size in 3000 12000; do
    r=$(python3 -I "$HERE/tcp_echo.py" check $p 18081 $size 2>&1)
    [ "$r" = ok ] && pass "$n ${size}-byte first write echoed intact" || fail "$n ${size}-byte first write: $r"
  done
done

# --- 2. 1 GiB download sha256 ------------------------------------------------
BIG=${BIG:-big}; want=$(cat www/$BIG.sha256); mib=$(( $(stat -c %s www/$BIG.bin) / 1048576 ))
for m in reality:11080 ktls:11081; do n=${m%%:*} p=${m##*:}
  t0=$(date +%s.%N)
  got=$(C $p http://127.0.0.1:18080/$BIG.bin | sha256sum | cut -d' ' -f1)
  t=$(echo "$(date +%s.%N) - $t0" | bc)
  [ "$got" = "$want" ] && pass "$n ${mib} MiB sha256 $got (${t}s)" || fail "$n ${mib} MiB sha256 got $got want $want"
done
echo "tls_stat after downloads: $(tls_stat)"

# --- 3. REALITY probes see the cover -----------------------------------------
body=$(curl -sS -k --noproxy '*' --max-time 10 --resolve cover.test:18443:127.0.0.1 https://cover.test:18443/)
[ "$body" = "COVER-SITE-OK" ] && pass "curl --resolve to the REALITY port shows the cover: $body" || fail "cover via REALITY port: '$body'"
subj=$(echo | openssl s_client -connect 127.0.0.1:18443 -servername cover.test 2>/dev/null | openssl x509 -noout -subject 2>/dev/null)
[ "$subj" = "$(openssl x509 -in cover.pem -noout -subject)" ] && pass "TLS probe gets the cover certificate ($subj)" || fail "cover certificate: '$subj'"

# --- 4. REALITY negatives fall through to the cover --------------------------
OTHER_PUB=$("$BIN" generate x25519 --json | python3 -c 'import json,sys;print(json.load(sys.stdin)["publicKey"])')
reality_negative() { # name port outbound
  # Xray 26 verifies the presented certificate as ordinary WebPKI TLS when the
  # REALITY HMAC does not match. "x509: certificate signed by unknown
  # authority" therefore means it received the cover's real (self-signed)
  # certificate instead of REALITY's temporary one: the server forwarded the
  # handshake to the cover.
  xray_client "$1" "$2" "$3"
  if C "$2" --max-time 15 -o /dev/null http://127.0.0.1:18080/small.txt 2>/dev/null; then fail "$1: request succeeded"; return; fi
  sleep 0.5
  if grep -q "x509: certificate signed by unknown authority" "xray-$1.log"; then
    pass "$1: refused; client was handed the cover certificate (xray: x509: certificate signed by unknown authority)"
  else fail "$1: no cover evidence: $(grep -o 'failed to process outbound traffic.*' "xray-$1.log" | head -1)"; fi
}
reality_negative wrong-shortid 11082 "$(reality_out r 18443 $RUUID $PUB fedcba9876543210 xtls-rprx-vision)"
reality_negative wrong-key     11083 "$(reality_out r 18443 $RUUID $OTHER_PUB $SID xtls-rprx-vision)"
# A wrong UUID passes REALITY (key and shortId are right), so it is refused
# inside the tunnel, not sent to the cover.
xray_client wrong-uuid 11084 "$(reality_out r 18443 22222222-2222-4222-8222-222222222222 $PUB $SID xtls-rprx-vision)"
rej0=$(grep -c '"connection_rejected"' server.log)
if C 11084 --max-time 15 -o /dev/null http://127.0.0.1:18080/small.txt 2>/dev/null; then fail "wrong-uuid: request succeeded"
else sleep 0.5; [ "$(grep -c '"connection_rejected"' server.log)" -gt "$rej0" ] && pass "wrong-uuid: refused inside REALITY ($(grep '"connection_rejected"' server.log | tail -1 | grep -o '"reason":"[a-z_]*"'))" || fail "wrong-uuid: no rejection logged"; fi
# Stale timestamp: a second server whose clock runs 10 minutes ahead, with a
# 60 s window, sees every client timestamp as stale.
server_json 18453 18455 60000 > server-skew.json
faketime -f '+10m' "$BIN" run -c server-skew.json > server-skew.log 2>&1 & PIDS+=($!)
wait_port 18453
reality_negative stale-timestamp 11085 "$(reality_out r 18453 $RUUID $PUB $SID xtls-rprx-vision)"
# Controls: the skew alone (window off) and the window alone (no skew) both
# accept, so the refusal above is the timestamp check.
server_json 18463 18465 0 > server-skew-nowindow.json
faketime -f '+10m' "$BIN" run -c server-skew-nowindow.json > server-skew-nowindow.log 2>&1 & PIDS+=($!)
server_json 18473 18475 60000 > server-window.json
"$BIN" run -c server-window.json > server-window.log 2>&1 & PIDS+=($!)
wait_port 18463; wait_port 18473
xray_client ctl-skew 11089 "$(reality_out r 18463 $RUUID $PUB $SID xtls-rprx-vision)"
xray_client ctl-window 11090 "$(reality_out r 18473 $RUUID $PUB $SID xtls-rprx-vision)"
[ "$(C 11089 http://127.0.0.1:18080/small.txt)" = "$(cat www/small.txt)" ] && pass "control: clock +10m with maxTimeDiffMs 0 accepts" || fail "control skew/no-window"
[ "$(C 11090 http://127.0.0.1:18080/small.txt)" = "$(cat www/small.txt)" ] && pass "control: no skew with maxTimeDiffMs 60000 accepts" || fail "control window/no-skew"

# --- 5. ktls negatives go to the fallback web server --------------------------
ktls_negative() { # name port outbound
  xray_client "$1" "$2" "$3"
  got=$(C "$2" --max-time 15 http://127.0.0.1:18080/small.txt 2>&1)
  sleep 0.5
  local rej; rej=$(grep '"ktls_session_completed"' server.log | grep -o '"rejection":"[a-z_]*"' | tail -1)
  [ "$got" != "$(cat www/small.txt)" ] && [ -n "$rej" ] && pass "$1: refused, forwarded to fallback ($rej)" || fail "$1: got '$got' rej=$rej"
}
ktls_negative ktls-wrong-uuid 11086 "$(ktls_out k 18445 22222222-2222-4222-8222-222222222222 '')"
ktls_negative ktls-vision-flow 11087 "$(ktls_out k 18445 $KUUID xtls-rprx-vision)"
body=$(curl -sS -k --noproxy '*' --max-time 10 --resolve test.vless.local:18445:127.0.0.1 https://test.vless.local:18445/small.txt)
[ "$body" = "$(cat www/small.txt)" ] && pass "plain HTTPS to the ktls port is served by the fallback web server" || fail "ktls https probe: '$body'"
# Short probes that look like the start of a VLESS request: an unknown UUID is
# refused as soon as its 16 bytes are in, and a request cut short goes to the
# fallback instead of being closed by the server.
short_probe() { # name bytes-as-python-expr expected-rejection
  python3 -c '
import socket, ssl, sys, time
c = ssl.create_default_context(); c.check_hostname = False; c.verify_mode = ssl.CERT_NONE
s = c.wrap_socket(socket.create_connection(("127.0.0.1", 18445)), server_hostname="test.vless.local")
s.sendall(eval(sys.argv[1])); time.sleep(0.3); s.unwrap(); time.sleep(0.5)' "$2" 2>/dev/null
  local rej; rej=$(grep '"ktls_session_completed"' server.log | grep -o '"rejection":"[a-z_]*"' | tail -1)
  [ "$rej" = "\"rejection\":\"$3\"" ] && pass "$1: forwarded to fallback ($rej)" || fail "$1: rej=$rej"
}
short_probe ktls-short-unknown-uuid 'b"\x00" + bytes(range(16))' unknown_user
short_probe ktls-short-incomplete 'b"\x00\x01\x02"' incomplete_request

# --- 6. UDP via SOCKS UDP ASSOCIATE -------------------------------------------
# Xray carries UDP to ports other than 53/443 as XUDP (Mux) unless
# XRAY_CONE_DISABLED=true, which makes it use plain VLESS UDP (command 0x02).
# Xray's client does not put a datagram of 8000 bytes or more into an XUDP
# stream (the server sees no uplink bytes for it), so XUDP is checked up to
# 7000 bytes; plain VLESS UDP below still carries 8000.
for m in reality:11080 ktls:11081; do n=${m%%:*} p=${m##*:}
  UDP_SIZES=1,512,1400,4000,7000 python3 -I "$HERE/udp.py" client $p 15353 > udp-$n.out 2>&1 && pass "$n UDP over XUDP: $(tail -1 udp-$n.out)" || fail "$n UDP XUDP: $(tail -3 udp-$n.out)"
done
xray_client ktls-cone-off 11088 "$(ktls_out k 18445 $KUUID '')" XRAY_CONE_DISABLED=true
python3 -I "$HERE/udp.py" client 11088 15353 > udp-ktls-plain.out 2>&1 && sleep 0.5 \
  && grep '"ktls_session_completed"' server.log | grep -q '"command":"udp"' \
  && pass "ktls UDP as VLESS command 0x02: $(tail -1 udp-ktls-plain.out)" || fail "ktls plain UDP: $(tail -3 udp-ktls-plain.out)"
grep '"ktls_session_completed"' server.log | grep -q '"command":"xudp"' && pass "server log shows ktls xudp sessions" || fail "no ktls xudp session in log"

echo "tls_stat end: $(tls_stat)"
echo "ktls sessions by command/mode:"; grep '"ktls_session_completed"' server.log | python3 -c '
import json,sys,collections
c=collections.Counter((e["mode"],e["command"],e.get("relay",""),e.get("rejection","")) for e in map(json.loads,sys.stdin))
[print("   ",k,v) for k,v in sorted(c.items())]'
grep -c '"connection_rejected"' server.log | sed 's/^/connection_rejected events: /'
echo "RESULT: $FAILS failure(s)"
exit $FAILS
