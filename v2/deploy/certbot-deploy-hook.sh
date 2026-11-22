#!/bin/sh
# certbot deploy hook for reality-ktls: copies a renewed certificate to where
# the service (an unprivileged user) can read it, then reloads without dropping
# connections. certbot runs it only after a successful issue or renewal.
#
# Install:
#   install -m 755 certbot-deploy-hook.sh /etc/letsencrypt/renewal-hooks/deploy/reality-ktls.sh
# First certificate (port 80 must be free, or use --webroot / a DNS plugin):
#   certbot certonly --standalone -d vpn.example.org
#   RENEWED_LINEAGE=/etc/letsencrypt/live/vpn.example.org \
#     /etc/letsencrypt/renewal-hooks/deploy/reality-ktls.sh
#
# DOMAIN limits the hook to one lineage when certbot manages several; the
# paths must match `[ktls] cert` and `key` in config.toml.
set -eu
DOMAIN=${DOMAIN:-}
DEST=${DEST:-/etc/reality-ktls}
GROUP=${GROUP:-reality-ktls}

[ -n "${RENEWED_LINEAGE:-}" ] || { echo "RENEWED_LINEAGE is not set (run by certbot)" >&2; exit 1; }
if [ -n "$DOMAIN" ] && [ "$(basename "$RENEWED_LINEAGE")" != "$DOMAIN" ]; then exit 0; fi

# Write next to the target and rename, so the server never reads a half-written
# file, and the key is never readable by others even for a moment.
umask 077
install -m 640 -g "$GROUP" "$RENEWED_LINEAGE/fullchain.pem" "$DEST/fullchain.pem.new"
install -m 640 -g "$GROUP" "$RENEWED_LINEAGE/privkey.pem" "$DEST/privkey.pem.new"
mv -f "$DEST/fullchain.pem.new" "$DEST/fullchain.pem"
mv -f "$DEST/privkey.pem.new" "$DEST/privkey.pem"

# `check` first: a reload with a broken pair would be refused anyway, but this
# puts the reason in certbot's log.
if /usr/local/bin/reality-ktls check -c "$DEST/config.toml"; then
  systemctl try-reload-or-restart reality-ktls
else
  echo "reality-ktls: config check failed; not reloading" >&2
  exit 1
fi
