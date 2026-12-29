#!/bin/sh
# RustFS's drives and pools (core decision 0091, point 3), and its
# console's sign-in: the first entrypoint of the service `rustfs` in
# compose.yml, before rustfs-tls.sh.
#
# LAKE_DRIVES is how many drives the node has, each a disk of its own:
#   1 (the default)  RustFS keeps its data in /data itself (RUSTFS_VOLUMES
#                    /data), or in /data/1 when that is a disk of its own
#                    (the node agent's drives, QD_DRIVES_DIR). Allowed, but
#                    such a node never grows in place: RustFS refuses more
#                    drives or an added pool beside it.
#   N, 2 or more     RustFS keeps its data in /data/1 to /data/N
#                    (RUSTFS_VOLUMES /data/{1...N}), one erasure-coded set,
#                    to which a pool of new nodes can later be added. Four
#                    is advised.
# The number is the node's for good: RustFS refuses to start when it
# changes. Each /data/<n> must be a mount point of its own (LAKE_DATA in
# compose.yml), as RustFS refuses two drives on one disk; this script says
# which one is not, before RustFS does.
#
# QD_LAKE_POOLS, from the core once the lake moved into pools (core
# decision 0110), is every pool of the lake in order, the same on every
# node, space-separated, each `<node>[,<node>…]:<drives of each node>`
# (`lake-p1,lake-p2,lake-p3,lake-p4:1`). The nodes of a pool are one name
# with consecutive numbers, as RustFS names a pool by one pattern
# (`https://lake-p{1...4}:9000/data/1`). Every drive is named by URL on
# RustFS's own port, which its peers reach directly (QD_LAKE_PEER_BIND in
# compose.yml), and the nodes require each other's machine certificate
# (RUSTFS_SERVER_MTLS_ENABLE, the CA trusted and the certificate
# presented: rustfs-tls.sh). This machine must be in one pool, with its
# LAKE_DRIVES; every pool has the same width (RustFS 1.1.0 refuses mixed
# ones).
#
# The list is read from the file /etc/qd/lake/pools (the node agent's
# `lake/pools` in the module's folder, rewritten in place) and, without
# that file, from the environment. A file, so that a new list does not
# recreate this container: RustFS 1.1.0 refuses to start a node whose list
# differs from its peers' (but a strict prefix while they serve, which a
# new pool's nodes wait in), so a pool joins, or leaves after its
# decommission, by RustFS's pool maintenance and hot reload (the adapter's
# `POST /pools/reload`, which the core asks), switching every running node
# in place and rewriting the file RustFS reads its list from on a reload,
# RUSTFS_CONFIG_FILE; this script writes that file at each start with the
# list RustFS starts with. The node agent's file follows within a minute,
# so a node restarted later starts with the lake's list
# (tools/verify/rustfs_expand.sh).
#
# QD_LAKE_POOL_WAITING, from the core, names this machine's pool while not
# every node of it is approved: RustFS does not start (a pool forms with
# all of its nodes at once) and the container waits, healthy, until the
# core hands the lake's pools with it (`drives.sh health`).
#
# QD_LAKE_POOL_REMOVED, from the core, names this machine's pool once it
# was decommissioned and taken out of the lake (core decision 0108): every
# object is on the other pools, which no longer name it. RustFS does not
# start, the container stays healthy, and the machine waits to be retired;
# its drives keep what RustFS left (nothing of the lake's).
#
# QD_LAKE_DRBD=1, from the node agent (core decision 0109): the machine's
# one data disk is a DRBD peer, mounted as /data/1 only while this machine
# holds the lake (DRBD's primary, by drbd-reactor's promoter). Until the
# DRBD file system's marker is in /data/1, RustFS does not start and the
# container waits, healthy: a secondary's RustFS never writes beside the
# lake. The promoter restarts this container once the disk is mounted, and
# stops it before unmounting it.
set -eu
DRIVES=${LAKE_DRIVES:-1}
PORT=9000
WAITING_MARK=/tmp/qd-pool-waiting
DRBD_MARK=.qd-lake-drbd

fail() {
  echo "rustfs-drives: $*" >&2
  exit 1
}

# `drives.sh health`: RustFS answers on its port, or the node waits for its
# pool.
if [ "${1:-}" = health ]; then
  [ -e "$WAITING_MARK" ] && exit 0
  exec nc -z 127.0.0.1 "$PORT"
fi

case "$DRIVES" in
  '' | *[!0-9]* | 0*) fail "LAKE_DRIVES is $DRIVES: it must be 1 or more" ;;
esac
[ "$DRIVES" -le 32 ] || fail "LAKE_DRIVES is $DRIVES: at most 32 drives on one node"

# Whether /data/<n> is a disk of its own (another device than /data).
own_disk() { [ -d "/data/$1" ] && [ "$(stat -c %d "/data/$1")" != "$(stat -c %d /data)" ]; }

check_drives() {
  n=1
  while [ "$n" -le "$DRIVES" ]; do
    [ -d "/data/$n" ] || fail "LAKE_DRIVES is $DRIVES but there is no drive $n (/data/$n)"
    own_disk "$n" || fail "drive $n (/data/$n) is not a disk of its own: mount one there"
    n=$((n + 1))
  done
}

# The drives' part of a URL: /data/1, or /data/{1...N}.
drive_path() {
  if [ "$1" = 1 ]; then echo /data/1; else echo "/data/{1...$1}"; fi
}

# One pool's pattern from `<node>[,<node>…]:<drives>`; sets IN_POOL when
# this machine is one of its nodes.
pool_pattern() {
  spec=$1
  nodes=${spec%:*}
  drives=${spec##*:}
  [ "$nodes" != "$spec" ] || fail "a pool of QD_LAKE_POOLS has no drives: $spec"
  case "$drives" in '' | *[!0-9]* | 0*) fail "a pool of QD_LAKE_POOLS has bad drives: $spec" ;; esac
  case "$nodes" in
  *,*)
    first=${nodes%%,*}
    prefix=$(printf '%s' "$first" | sed 's/[0-9]*$//')
    from=${first#"$prefix"}
    [ -n "$prefix" ] && [ -n "$from" ] || fail "a pool's nodes are not numbered: $nodes"
    case "$from" in 0?*) fail "a pool's node is numbered with a leading zero: $first" ;; esac
    want=$from
    old_ifs=$IFS
    IFS=,
    for node in $nodes; do
      [ "$node" = "$prefix$want" ] || fail "a pool's nodes are not one name with consecutive numbers: $nodes"
      [ "$node" != "$QD_MACHINE_NAME" ] || IN_POOL=$drives
      want=$((want + 1))
    done
    IFS=$old_ifs
    host="$prefix{$from...$((want - 1))}"
    ;;
  *)
    [ "$drives" -ge 2 ] || fail "a pool of one node needs two drives or more: $spec"
    host=$nodes
    [ "$nodes" != "$QD_MACHINE_NAME" ] || IN_POOL=$drives
    ;;
  esac
  echo "https://$host:$PORT$(drive_path "$drives")"
}

if [ -n "${QD_LAKE_POOL_REMOVED:-}" ]; then
  : >"$WAITING_MARK"
  echo "rustfs-drives: this machine's pool ${QD_LAKE_POOL_REMOVED} was decommissioned and is out of the lake: RustFS does not start; retire the machine" >&2
  exec sleep 2147483647
fi

if [ "${QD_LAKE_DRBD:-}" = 1 ] && [ ! -e "/data/1/$DRBD_MARK" ]; then
  : >"$WAITING_MARK"
  echo "rustfs-drives: the lake's disk is a DRBD peer and not this machine's now (a secondary): RustFS waits; drbd-reactor restarts it once this machine holds the lake" >&2
  exec sleep 2147483647
fi
rm -f "$WAITING_MARK"

if [ -n "${QD_LAKE_POOL_WAITING:-}" ]; then
  : >"$WAITING_MARK"
  echo "rustfs-drives: this machine is in pool ${QD_LAKE_POOL_WAITING}, which waits for its other nodes: RustFS starts once every node of it is approved" >&2
  exec sleep 2147483647
fi

POOLS_FILE=${QD_LAKE_POOLS_FILE:-/etc/qd/lake/pools}
if [ -f "$POOLS_FILE" ]; then
  QD_LAKE_POOLS=$(tr -s ' \t\n' '   ' <"$POOLS_FILE" | sed 's/^ *//; s/ *$//')
fi

if [ -n "${QD_LAKE_POOLS:-}" ]; then
  : "${QD_MACHINE_NAME:?set QD_MACHINE_NAME to the lake machine's name}"
  RUSTFS_VOLUMES=''
  IN_POOL=''
  for spec in $QD_LAKE_POOLS; do
    # (pool_pattern sets IN_POOL in this shell: not in a command substitution.)
    pool_pattern "$spec" >/tmp/qd-pool-pattern
    RUSTFS_VOLUMES="${RUSTFS_VOLUMES:+$RUSTFS_VOLUMES }$(cat /tmp/qd-pool-pattern)"
  done
  rm -f /tmp/qd-pool-pattern
  [ -n "$IN_POOL" ] || fail "this machine ($QD_MACHINE_NAME) is in none of the lake's pools: $QD_LAKE_POOLS"
  [ "$IN_POOL" = "$DRIVES" ] || fail "the lake's pools give this machine $IN_POOL drive(s); it has $DRIVES (LAKE_DRIVES)"
  check_drives
  # The nodes reach each other directly, each presenting its machine
  # certificate and requiring the others' (rustfs-tls.sh).
  export RUSTFS_SERVER_MTLS_ENABLE=1 QD_RUSTFS_TLS_TRUST_CA=1 QD_RUSTFS_TLS_CLIENT=1
elif [ "$DRIVES" = 1 ]; then
  if own_disk 1; then RUSTFS_VOLUMES=/data/1; else RUSTFS_VOLUMES=/data; fi
else
  check_drives
  RUSTFS_VOLUMES="/data/{1...$DRIVES}"
fi
export RUSTFS_VOLUMES
echo "rustfs-drives: $DRIVES drive(s), RUSTFS_VOLUMES=$RUSTFS_VOLUMES" >&2
# The file RustFS 1.1.0 reads its list from on a pool hot reload, and
# rewrites when one commits (RUSTFS_CONFIG_FILE, in a tmpfs of uid 10001:
# writable by RustFS, made again at each start).
if [ -n "${RUSTFS_CONFIG_FILE:-}" ]; then
  printf 'RUSTFS_VOLUMES="%s"\n' "$RUSTFS_VOLUMES" >"$RUSTFS_CONFIG_FILE" ||
    fail "cannot write RustFS's configuration file $RUSTFS_CONFIG_FILE"
fi

# The console's sign-in with Government Data (quality-sdk decision 0009,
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
  echo "rustfs-drives: no OIDC issuer or client secret: the console's sign-in with Government Data is off" >&2
fi

# A files source's events (quality decision 0114, amendment of 2026-12-24):
# the lake adapter makes RustFS's webhook target to the module on the
# master (lake-rustfs-admin's file_events), which posts by the master's
# internal name; RustFS 1.1.0 posts to a private address only for an
# origin listed at its start (1.0.7 has no such list). What it could not
# deliver waits in a queue on the lake's first drive, so it follows the
# disk (DRBD) and stays a pool's node's own: `.qd-events` there (RustFS
# lists no bucket of a name starting with a dot), linked as
# /tmp/qd-events, the one path the target names whatever the drives.
export RUSTFS_NOTIFY_ENABLE=true
if [ -n "${QD_CORE_NAME:-}" ]; then
  export RUSTFS_OUTBOUND_ALLOW_ORIGINS="${RUSTFS_OUTBOUND_ALLOW_ORIGINS:+$RUSTFS_OUTBOUND_ALLOW_ORIGINS,}https://$QD_CORE_NAME"
fi
FIRST=${RUSTFS_VOLUMES%% *}
case "$FIRST" in
  *'{'*) FIRST=${FIRST%%\{*}1 ;;
esac
case "$FIRST" in
  http*://*) FIRST=/data/1 ;;
esac
if mkdir -p "$FIRST/.qd-events" 2>/dev/null; then
  ln -sfn "$FIRST/.qd-events" /tmp/qd-events
else
  echo "rustfs-drives: no queue for the file events on $FIRST: events not delivered at once wait in memory only" >&2
  mkdir -p /tmp/qd-events
fi

exec /etc/qd/rustfs/tls.sh "$@"
