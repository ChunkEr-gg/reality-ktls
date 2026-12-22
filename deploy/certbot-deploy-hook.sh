#!/bin/sh
# certbot deploy hook for reality-ktls: copies a renewed certificate to where
# the service (an unprivileged user) can read it, then reloads without dropping
# connections. certbot runs it only after a successful issue or renewal.
#
# Install (set DOMAIN below, or `sudo reality-ktls setup` does all of this):
#   install -m 755 certbot-deploy-hook.sh /etc/letsencrypt/renewal-hooks/deploy/reality-ktls.sh
# First certificate (port 80 must be free, or use --webroot / a DNS plugin):
#   certbot certonly --standalone -d vpn.example.org
#   RENEWED_LINEAGE=/etc/letsencrypt/live/vpn.example.org \
#     /etc/letsencrypt/renewal-hooks/deploy/reality-ktls.sh
#
# certbot runs every deploy hook for every certificate it renews, so DOMAIN
# (the lineage name under /etc/letsencrypt/live) is required: without it, a
# renewal for another site on this host would replace the server's
# certificate. The paths must match `[ktls] cert` and `key` in CONFIG.
set -eu
DOMAIN=${DOMAIN:-}
DEST=${DEST:-/etc/reality-ktls}
CONFIG=${CONFIG:-$DEST/config.toml}
GROUP=${GROUP:-reality-ktls}
BIN=${BIN:-/usr/local/bin/reality-ktls}

[ -n "${RENEWED_LINEAGE:-}" ] || { echo "RENEWED_LINEAGE is not set (run by certbot)" >&2; exit 1; }
if [ -z "$DOMAIN" ]; then
  echo "reality-ktls: DOMAIN is not set in $0; not touching the certificate" >&2
  exit 1
fi
[ "$(basename -- "$RENEWED_LINEAGE")" = "$DOMAIN" ] || exit 0
# Without the binary nothing can be checked, so nothing is touched.
if [ ! -x "$BIN" ]; then
  echo "reality-ktls: $BIN not found; not touching the certificate" >&2
  exit 1
fi

# Write next to the target and rename, so the server never reads a half-written
# file, and the key is never readable by others even for a moment. Each file is
# backed up independently until the new pair has passed `check`; if a file was
# absent before, a rejected one is removed again so a later run starts afresh.
umask 077
trap 'rm -f "$DEST/fullchain.pem.new" "$DEST/privkey.pem.new"' EXIT
install -m 640 -g "$GROUP" "$RENEWED_LINEAGE/fullchain.pem" "$DEST/fullchain.pem.new"
install -m 640 -g "$GROUP" "$RENEWED_LINEAGE/privkey.pem" "$DEST/privkey.pem.new"
had_cert=
had_key=
if [ -e "$DEST/fullchain.pem" ]; then
  cp -p "$DEST/fullchain.pem" "$DEST/fullchain.pem.old"
  had_cert=1
fi
if [ -e "$DEST/privkey.pem" ]; then
  cp -p "$DEST/privkey.pem" "$DEST/privkey.pem.old"
  had_key=1
fi
mv -f "$DEST/fullchain.pem.new" "$DEST/fullchain.pem"
mv -f "$DEST/privkey.pem.new" "$DEST/privkey.pem"

# `check` loads the pair and refuses one that does not cover the configured
# kTLS domains, so a wrong certificate is put back before any reload.
# `--ignore-bind-overlap` permits configs whose listeners come from systemd
# socket activation.
if "$BIN" check --ignore-bind-overlap -c "$CONFIG"; then
  rm -f "$DEST/fullchain.pem.old" "$DEST/privkey.pem.old"
  # Only when the unit is installed; otherwise the next start loads the pair.
  if systemctl cat reality-ktls >/dev/null 2>&1; then
    systemctl try-reload-or-restart reality-ktls
  fi
else
  if [ -n "$had_cert" ]; then
    mv -f "$DEST/fullchain.pem.old" "$DEST/fullchain.pem"
  else
    rm -f "$DEST/fullchain.pem"
  fi
  if [ -n "$had_key" ]; then
    mv -f "$DEST/privkey.pem.old" "$DEST/privkey.pem"
  else
    rm -f "$DEST/privkey.pem"
  fi
  if [ -n "$had_cert" ] || [ -n "$had_key" ]; then
    echo "reality-ktls: check failed with the new certificate; kept the previous file(s)" >&2
  else
    echo "reality-ktls: check failed with the new certificate; nothing was installed" >&2
  fi
  exit 1
fi
