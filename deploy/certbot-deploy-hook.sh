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

# Serialize setup and certbot renewals of this directory, including validation
# and reload. The directory lock disappears when the process exits.
umask 077
exec 9<"$DEST"
flock -w 30 9 || { echo "reality-ktls: could not lock $DEST for renewal" >&2; exit 1; }

# Stage on the destination filesystem. Private names leave unrelated .new
# and .old files alone, including links left by earlier installations.
work=$(mktemp -d -- "$DEST/.renew-XXXXXXXX")
rollback=no
cleanup() {
  status=$?
  trap - EXIT
  trap '' HUP INT TERM
  if [ "$rollback" = yes ]; then
    failed=no
    for file in fullchain.pem privkey.pem; do
      if [ -e "$work/$file.old" ] || [ -L "$work/$file.old" ]; then
        mv -fT -- "$work/$file.old" "$DEST/$file" || failed=yes
      else
        rm -f -- "$DEST/$file" || failed=yes
      fi
    done
    if [ "$failed" = yes ]; then
      echo "reality-ktls: rollback incomplete. Recovery files remain in $work" >&2
      exit 1
    fi
  fi
  rm -f -- "$work/fullchain.pem.new" "$work/privkey.pem.new" \
           "$work/fullchain.pem.old" "$work/privkey.pem.old"
  rmdir -- "$work"
  exit "$status"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

for file in fullchain.pem privkey.pem; do
  install -m 640 -g "$GROUP" -- "$RENEWED_LINEAGE/$file" "$work/$file.new"
  if [ -L "$DEST/$file" ] || [ -f "$DEST/$file" ]; then
    cp -a -- "$DEST/$file" "$work/$file.old"
  elif [ -e "$DEST/$file" ]; then
    echo "reality-ktls: expected a regular file at $DEST/$file" >&2
    exit 1
  fi
done

# A failed second rename, interrupted check or rejected pair restores both
# entries. A failed reload leaves the validated pair ready for the next start.
rollback=yes
mv -fT -- "$work/fullchain.pem.new" "$DEST/fullchain.pem"
mv -fT -- "$work/privkey.pem.new" "$DEST/privkey.pem"
if ! "$BIN" check --ignore-bind-overlap -c "$CONFIG" 9<&-; then
  echo "reality-ktls: check failed with the new certificate. Restoring previous files." >&2
  exit 1
fi
rollback=no
# The service may be running a different configuration on this host.
"$BIN" reload -c "$CONFIG" 9<&-
