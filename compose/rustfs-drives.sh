#!/bin/sh
# RustFS's drives on one node (core decision 0091, point 3), and its
# console's sign-in: the first entrypoint of the service `rustfs` in
# compose.yml, before rustfs-tls.sh.
#
# LAKE_DRIVES is how many drives the node has, each a disk of its own:
#   1 (the default)  RustFS keeps its data in /data itself (RUSTFS_VOLUMES
#                    /data). Allowed, but such a node never grows in place:
#                    RustFS refuses more drives or an added pool beside it.
#   N, 2 or more     RustFS keeps its data in /data/1 to /data/N
#                    (RUSTFS_VOLUMES /data/{1...N}), one erasure-coded set,
#                    to which a pool of new nodes can later be added. Four
#                    is advised.
# The number is the node's for good: RustFS refuses to start when it
# changes. Each /data/<n> must be a mount point of its own (LAKE_DATA in
# compose.yml), as RustFS refuses two drives on one disk; this script says
# which one is not, before RustFS does.
set -eu
DRIVES=${LAKE_DRIVES:-1}

fail() {
  echo "rustfs-drives: $*" >&2
  exit 1
}

case "$DRIVES" in
  '' | *[!0-9]* | 0*) fail "LAKE_DRIVES is $DRIVES: it must be 1 or more" ;;
esac
[ "$DRIVES" -le 32 ] || fail "LAKE_DRIVES is $DRIVES: at most 32 drives on one node"

if [ "$DRIVES" = 1 ]; then
  RUSTFS_VOLUMES=/data
else
  parent=$(stat -c %d /data)
  n=1
  while [ "$n" -le "$DRIVES" ]; do
    [ -d "/data/$n" ] || fail "LAKE_DRIVES is $DRIVES but there is no drive $n (/data/$n)"
    [ "$(stat -c %d "/data/$n")" != "$parent" ] ||
      fail "drive $n (/data/$n) is not a disk of its own: mount one there"
    n=$((n + 1))
  done
  RUSTFS_VOLUMES="/data/{1...$DRIVES}"
fi
export RUSTFS_VOLUMES
echo "rustfs-drives: $DRIVES drive(s), RUSTFS_VOLUMES=$RUSTFS_VOLUMES" >&2

# The console's sign-in with Quality Data (quality-sdk decision 0009,
# amendment of 2026-11-30): on with the core's issuer (QD_OIDC_ISSUER) and
# the client's secret (QD_RUSTFS_OIDC_SECRET_FILE), the URLs made from the
# issuer's origin (the issuer is <origin>/api), and off otherwise. RustFS
# reads its settings from its environment only, so the secret goes there,
# never to a log. Its provider unreachable, RustFS still starts
# (tools/verify/rustfs_console_oidc.sh).
ISSUER=${QD_OIDC_ISSUER:-}
ISSUER=${ISSUER%/}
SECRET_FILE=${QD_RUSTFS_OIDC_SECRET_FILE:-}
if [ -n "$ISSUER" ] && [ -n "$SECRET_FILE" ] && [ -s "$SECRET_FILE" ]; then
  ORIGIN=${ISSUER%/api}
  RUSTFS_IDENTITY_OPENID_CLIENT_SECRET=$(cat "$SECRET_FILE")
  export RUSTFS_IDENTITY_OPENID_CLIENT_SECRET
  export RUSTFS_IDENTITY_OPENID_ENABLE=on
  export RUSTFS_IDENTITY_OPENID_CONFIG_URL="$ISSUER/.well-known/openid-configuration"
  export RUSTFS_IDENTITY_OPENID_REDIRECT_URI="$ORIGIN/rustfs/admin/v3/oidc/callback/default"
  export RUSTFS_OUTBOUND_ALLOW_ORIGINS="$ORIGIN"
  echo "rustfs-drives: the console signs people in at $ISSUER" >&2
  # The issuer's certificate may be one the installation's CA signs (no
  # public one, no ACME): RustFS trusts the system's roots and that CA (the
  # node agent's copy), so the console's sign-in reaches it either way.
  CA=${QD_RUSTFS_TLS_SOURCE:-/run/qd-node}/ca.crt
  ROOTS=${RUSTFS_TLS_PATH:-/run/rustfs-tls}/oidc-roots.pem
  for f in /etc/ssl/certs/ca-certificates.crt /etc/ssl/cert.pem; do
    if [ -s "$f" ]; then
      cat "$f" >"$ROOTS"
      break
    fi
  done
  if [ -s "$CA" ]; then
    cat "$CA" >>"$ROOTS"
    export SSL_CERT_FILE="$ROOTS"
  fi
else
  export RUSTFS_IDENTITY_OPENID_ENABLE=off
  echo "rustfs-drives: no OIDC issuer or client secret: the console's sign-in with Quality Data is off" >&2
fi

exec /etc/qd/rustfs/tls.sh "$@"
