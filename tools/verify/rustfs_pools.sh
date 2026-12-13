#!/bin/bash
# How a lake-rustfs lake that starts on one node of several drives grows by
# pools on RustFS 1.0.5, as compose/rustfs-drives.sh runs it (core decision
# 0091, point 3, its V1 (e) again with TLS and client certificates):
#
#   (a) one node, four drives, path style (RUSTFS_VOLUMES /data/{1...4}),
#       TLS with no client certificate asked: what a lake runs today;
#   (b) the same node again by URL (https://lake-1:9000/data/{1...4}),
#       client certificates required, its own name on its loopback: does
#       it start on the drives (a) formatted, the objects intact;
#   (c) a second pool of one node of four drives (lake-2), every node given
#       "<pool 1> <pool 2>": does a node listen before the other is up, do
#       both serve the old objects, do new writes land, which pools the
#       admin API lists;
#   (d) a third pool of two nodes of one drive each (lake-{3...4}): a pool
#       smaller than the first one's erasure set;
#   (e) one node given the old list while the others have the new one;
#   (f) the admin API's pool routes (list, status, decommission);
#   (g) decommissioning the third pool;
#   (h) compose/rustfs-drives.sh and rustfs-tls.sh as compose.yml runs them,
#       from the core's QD_LAKE_POOLS ("lake-1:4 lake-2:4") and each node's
#       machine certificate (machine.pem): two new nodes of four drives
#       each (tmpfs, each a device of its own) form one lake of two pools.
#
# Each node stands for a server: a container of its own on one network,
# reached by its name (a network alias), resolving its own name to its
# loopback, presenting its own certificate of a throwaway CA (O=qd, OU=lake,
# its name the CN and only DNS name) to its peers. Every drive is a Docker
# volume of one host disk, so RUSTFS_UNSAFE_BYPASS_DISK_CHECK=true, as
# RustFS allows for tests only; on a server each drive is its own disk.
#
# Throwaway containers and volumes only (qs-verify-pools-…), random root
# keys never printed, synthetic objects. Run alone, from the repository
# root:
#
#   bash tools/verify/rustfs_pools.sh
#
# Needs docker and openssl.
set -u
export LC_ALL=C
IMAGE=${RUSTFS_IMAGE:-docker.io/rustfs/rustfs:1.0.7@sha256:69bd3c4d8d79b74723bfd68c9fbd9085155d4d4b44a5a136d87502f3075cc68c}
P=qs-verify-pools
WAIT=${QD_VERIFY_WAIT:-90}
N=${QD_VERIFY_OBJECTS:-20}
D=$(mktemp -d)
chmod 700 "$D"
cleanup() {
  docker ps -aq --filter "name=^$P-" | xargs -r docker rm -f >/dev/null 2>&1
  docker volume ls -q --filter "name=^$P-" | xargs -r docker volume rm >/dev/null 2>&1
  docker network rm "$P" >/dev/null 2>&1
  rm -rf "$D"
}
trap cleanup EXIT
cleanup_quiet() { docker ps -aq --filter "name=^$P-" | xargs -r docker rm -f >/dev/null 2>&1; }
FAILED=0
ok() { printf '[OK  ] %s\n' "$*"; }
ko() {
  printf '[FAIL] %s\n' "$*"
  FAILED=1
}
note() { printf '[INFO] %s\n' "$*"; }

docker network create "$P" >/dev/null || exit 1

# --- A throwaway CA, a certificate per node and one for the client --------
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 1 \
  -subj "/CN=qs verify pools" -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign" -keyout "$D/ca.key" -out "$D/ca.crt" 2>/dev/null
cert() { # NAME: $D/tls-NAME with RustFS's file names
  local n=$1 t="$D/tls-$1"
  mkdir -p "$t"
  openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
    -subj "/O=qd/OU=lake/CN=$n" -keyout "$t/rustfs_key.pem" -out "$t/req.csr" 2>/dev/null
  printf 'subjectAltName=DNS:%s\nextendedKeyUsage=serverAuth,clientAuth\nkeyUsage=critical,digitalSignature\n' "$n" >"$t/ext"
  openssl x509 -req -in "$t/req.csr" -CA "$D/ca.crt" -CAkey "$D/ca.key" -CAcreateserial \
    -days 1 -extfile "$t/ext" -out "$t/rustfs_cert.pem" 2>/dev/null
  cp "$D/ca.crt" "$t/ca.crt"
  cp "$D/ca.crt" "$t/client_ca.crt"
  cp "$t/rustfs_cert.pem" "$t/client_cert.pem"
  cp "$t/rustfs_key.pem" "$t/client_key.pem"
  rm -f "$t/req.csr" "$t/ext"
}
for n in lake-1 lake-2 lake-3 lake-4 cli; do cert "$n"; done
printf 'RUSTFS_ACCESS_KEY=qs%s\nRUSTFS_SECRET_KEY=%s\n' "$(openssl rand -hex 8)" "$(openssl rand -hex 20)" >"$D/root.env"
chmod 644 "$D/root.env"
mkdir -p "$D/objects"
for i in $(seq 1 "$N"); do openssl rand -out "$D/objects/o$i" $((4096 + i * 997)); done
# Read by RustFS's user (uid 10001) in the containers: throwaway files.
chmod -R a+rX "$D"

# run_node NAME VOLUMES MODE DRIVES...: MODE `path` (a's TLS, no client
# certificate asked, only client_ca.crt and the pair) or `url` (client
# certificates required, ca.crt and the client pair, own name on loopback).
run_node() {
  local n=$1 v=$2 mode=$3
  shift 3
  local m=() tls="$D/tls-$n" extra=()
  for x in "$@"; do
    # A new volume is root's: RustFS's user is given it, as qd-join gives a
    # drive's file system.
    docker run --rm -v "$P-$n-$x:/x" alpine:3 chown 10001:10001 /x >/dev/null
    m+=(-v "$P-$n-$x:/data/$x")
  done
  if [ "$mode" = url ]; then
    extra=(--add-host "$n:127.0.0.1" -e RUSTFS_SERVER_MTLS_ENABLE=1)
  else
    extra=(-e RUSTFS_SERVER_MTLS_ENABLE=0)
  fi
  docker run -d --name "$P-$n" --hostname "$n" --network "$P" --network-alias "$n" \
    --env-file "$D/root.env" -e "RUSTFS_VOLUMES=$v" -e RUSTFS_UNSAFE_BYPASS_DISK_CHECK=true \
    -e RUSTFS_TLS_PATH=/tls -e RUSTFS_OBS_LOGGER_LEVEL=warn "${extra[@]}" \
    -v "$tls:/tls:ro" "${m[@]}" "$IMAGE" server --address :9000 >/dev/null
}
# The client: RustFS's image has curl; it presents its own certificate.
docker run -d --name "$P-cli" --network "$P" --entrypoint sleep -v "$D:/d:ro" "$IMAGE" infinity >/dev/null
curl_cli() { # curl arguments: signed with the root keys, the CA trusted
  docker exec "$P-cli" sh -c '. /d/root.env; exec curl -s --max-time 20 --cacert /d/ca.crt \
    --cert /d/tls-cli/client_cert.pem --key /d/tls-cli/client_key.pem \
    --user "$RUSTFS_ACCESS_KEY:$RUSTFS_SECRET_KEY" --aws-sigv4 "aws:amz:us-east-1:s3" "$@"' sh "$@"
}
code() { curl_cli -o /dev/null -w '%{http_code}' -X "$2" "https://$1:9000$3"; }
put() { curl_cli -o /dev/null -w '%{http_code}' -X PUT --data-binary "@/d/objects/$3" "https://$1:9000$2"; }
same() { # NODE PATH OBJECT: read back identical
  [ "$(curl_cli "https://$1:9000$2" | sha256sum)" = "$(sha256sum <"$D/objects/$3")" ]
}
ready() { # NODE: until a signed ListBuckets answers 200
  local t=0
  while [ $t -lt "$WAIT" ]; do
    [ "$(docker inspect -f '{{.State.Running}}' "$P-$1" 2>/dev/null)" = true ] || { echo exited; return 1; }
    [ "$(code "$1" GET /)" = 200 ] && { echo ready; return 0; }
    sleep 2
    t=$((t + 2))
  done
  echo "not ready after ${WAIT}s"
  return 1
}
listening() { docker exec "$P-$1" nc -z 127.0.0.1 9000 >/dev/null 2>&1 && echo yes || echo no; }
old_intact() { # NODE: how many of (a)'s objects read back intact
  local good=0 i
  for i in $(seq 1 "$N"); do same "$1" "/grow/o$i" "o$i" && good=$((good + 1)); done
  echo "$good"
}
new_writes() { # NODE TAG: how many new objects are written and read back
  local good=0 i
  for i in $(seq 1 "$N"); do
    [ "$(put "$1" "/grow/$2-$i" "o$i")" = 200 ] && same "$1" "/grow/$2-$i" "o$i" && good=$((good + 1))
  done
  echo "$good"
}
logtail() { docker logs --tail 6 "$P-$1" 2>&1 | sed 's/^/         /' | cut -c1-400; }
stop() { for n in "$@"; do docker rm -f "$P-$n" >/dev/null 2>&1; done; }
pools() { curl_cli "https://$1:9000/rustfs/admin/v3/pools/list"; }

POOL1="https://lake-1:9000/data/{1...4}"
POOL2="https://lake-2:9000/data/{1...4}"
POOL3="https://lake-{3...4}:9000/data/1"

echo "== (a) one node, four drives, path style"
run_node lake-1 "/data/{1...4}" path 1 2 3 4
r=$(ready lake-1)
if [ "$r" != ready ]; then
  ko "(a) the node starts: $r"
  logtail lake-1
  exit 1
fi
ok "(a) one node of four drives starts with RUSTFS_VOLUMES=/data/{1...4}"
[ "$(code lake-1 PUT /grow)" = 200 ] || ko "(a) bucket made"
w=$(new_writes lake-1 a)
[ "$w" = "$N" ] && ok "(a) $N objects written and read back" || ko "(a) written: $w of $N"
for i in $(seq 1 "$N"); do put lake-1 "/grow/o$i" "o$i" >/dev/null; done
stop lake-1

echo "== (b) the same node by URL, client certificates required"
run_node lake-1 "$POOL1" url 1 2 3 4
r=$(ready lake-1)
if [ "$r" = ready ]; then
  g=$(old_intact lake-1)
  [ "$g" = "$N" ] && ok "(b) path to URL: starts, $N objects intact" || ko "(b) intact: $g of $N"
else
  ko "(b) the node by URL starts: $r"
  logtail lake-1
fi
[ "$(docker exec "$P-cli" curl -s -o /dev/null -w '%{http_code}' --max-time 10 --cacert /d/ca.crt https://lake-1:9000/ 2>/dev/null)" = 000 ] &&
  ok "(b) a client with no certificate is refused at TLS" || ko "(b) a client with no certificate got an HTTP answer"
stop lake-1

echo "== (c) a second pool: lake-2, four drives"
run_node lake-1 "$POOL1 $POOL2" url 1 2 3 4
sleep 15
note "(c) lake-1 alone with two pools listens on 9000: $(listening lake-1); answers ListBuckets: $(code lake-1 GET /)"
run_node lake-2 "$POOL1 $POOL2" url 1 2 3 4
r=$(ready lake-1)
r2=$(ready lake-2)
if [ "$r" = ready ] && [ "$r2" = ready ]; then
  ok "(c) both nodes start with two pools"
  g=$(old_intact lake-1)
  g2=$(old_intact lake-2)
  [ "$g" = "$N" ] && [ "$g2" = "$N" ] && ok "(c) old objects intact through lake-1 ($g) and lake-2 ($g2)" ||
    ko "(c) old objects: lake-1 $g, lake-2 $g2 of $N"
  w=$(new_writes lake-2 c)
  [ "$w" = "$N" ] && ok "(c) $N new objects written through lake-2" || ko "(c) new writes: $w of $N"
  note "(c) pools listed: $(pools lake-1 | tr -d '\n' | cut -c1-600)"
  for x in 1 2 3 4; do
    note "(c) objects of bucket grow on lake-2's drive $x: $(docker run --rm -v "$P-lake-2-$x:/x:ro" alpine:3 sh -c 'ls /x/grow 2>/dev/null | wc -l')"
  done
else
  ko "(c) two pools start: lake-1 $r, lake-2 $r2"
  logtail lake-1
  logtail lake-2
fi

echo "== (f) the admin API's pool routes"
for route in "GET /rustfs/admin/v3/pools/list" "GET /rustfs/admin/v3/pools/status?pool=$POOL2" \
  "GET /rustfs/admin/v3/rebalance/status"; do
  set -- $route
  note "(f) $1 ${2%%\?*}: $(code lake-1 "$1" "$2")"
done
note "(f) pools/status of pool 2: $(curl_cli "https://lake-1:9000/rustfs/admin/v3/pools/status?pool=$(printf '%s' "$POOL2" | sed 's/{/%7B/;s/}/%7D/;s/:/%3A/g;s#/#%2F#g')" | tr -d '\n' | cut -c1-400)"
stop lake-1 lake-2

echo "== (d) a third pool: lake-{3...4}, one drive each"
ALL="$POOL1 $POOL2 $POOL3"
for n in lake-1 lake-2; do run_node "$n" "$ALL" url 1 2 3 4; done
for n in lake-3 lake-4; do run_node "$n" "$ALL" url 1; done
r=ready
for n in lake-1 lake-2 lake-3 lake-4; do
  rn=$(ready "$n")
  [ "$rn" = ready ] || r="$n $rn"
done
if [ "$r" = ready ]; then
  g=$(old_intact lake-3)
  w=$(new_writes lake-4 d)
  note "(d) a pool of two drives beside four-drive pools starts; old objects through lake-3: $g of $N, new writes through lake-4: $w of $N"
  [ "$g" = "$N" ] && [ "$w" = "$N" ] && ok "(d) a two-drive pool can be added" || ko "(d) a two-drive pool serves"
else
  note "(d) a pool of two drives beside four-drive pools does not start: $r"
  logtail lake-1
  logtail lake-3
fi

echo "== (g) decommissioning the third pool"
enc() { printf '%s' "$1" | sed 's/{/%7B/g;s/}/%7D/g;s/:/%3A/g;s#/#%2F#g'; }
note "(g) POST pools/decommission of pool 3: $(code lake-1 POST "/rustfs/admin/v3/pools/decommission?pool=$(enc "$POOL3")")"
t=0
while [ $t -lt 120 ]; do
  st=$(curl_cli "https://lake-1:9000/rustfs/admin/v3/pools/status?pool=$(enc "$POOL3")" | tr -d '\n')
  case $st in *'"decommissionStatus":"complete"'* | *'"decommissionStatus":"failed"'* | *'"decommissionStatus":"canceled"'*) break ;; esac
  sleep 5
  t=$((t + 5))
done
note "(g) after ${t}s: $(printf '%s' "$st" | grep -o '"decommissionStatus":"[a-z_]*"\|"decommissionInfo":{[^}]*}' | tr '\n' ' ' | cut -c1-500)"
g=$(old_intact lake-1)
note "(g) old objects intact through lake-1 after it: $g of $N"
d=0
for i in $(seq 1 "$N"); do same lake-1 "/grow/d-$i" "o$i" && d=$((d + 1)); done
note "(g) the objects written through lake-4 in (d) intact: $d of $N"

echo "== (e) one node given the old list"
stop lake-2
run_node lake-2 "$POOL1 $POOL2" url 1 2 3 4
sleep 20
note "(e) lake-2 with two pools among nodes with three: running $(docker inspect -f '{{.State.Running}}' "$P-lake-2"), ListBuckets $(code lake-2 GET /), lake-1 ListBuckets $(code lake-1 GET /)"
logtail lake-2

echo "== (h) the module's entrypoints, from QD_LAKE_POOLS"
stop lake-1 lake-2 lake-3 lake-4
root="$(cd "$(dirname "$0")/../.." && pwd)"
run_entry() { # NAME: the rustfs service as compose.yml runs it, in pools
  local n=$1 m="$D/machine-$1"
  mkdir -p "$m"
  cp "$D/ca.crt" "$m/ca.crt"
  cat "$D/tls-$n/rustfs_cert.pem" "$D/tls-$n/rustfs_key.pem" >"$m/machine.pem"
  chmod -R a+rX "$m"
  local t=()
  for x in 1 2 3 4; do t+=(--tmpfs "/data/$x:uid=10001,gid=10001"); done
  docker run -d --name "$P-$n" --hostname "$n" --network "$P" --network-alias "$n" --init \
    --env-file "$D/root.env" -e LAKE_DRIVES=4 -e "QD_MACHINE_NAME=$n" \
    -e "QD_LAKE_POOLS=lake-1:4 lake-2:4" -e RUSTFS_TLS_PATH=/run/rustfs-tls \
    -e RUSTFS_TLS_RELOAD_ENABLE=1 -e QD_RUSTFS_TLS_SOURCE=/run/qd-node -e RUSTFS_OBS_LOGGER_LEVEL=warn \
    -e RUSTFS_UNSAFE_BYPASS_DISK_CHECK=true --add-host "$n:127.0.0.1" \
    --tmpfs /run/rustfs-tls:uid=10001,gid=10001,mode=0700 "${t[@]}" -v "$m:/run/qd-node:ro" \
    -v "$root/compose/rustfs-drives.sh:/etc/qd/rustfs/drives.sh:ro" \
    -v "$root/compose/rustfs-tls.sh:/etc/qd/rustfs/tls.sh:ro" \
    --entrypoint /etc/qd/rustfs/drives.sh "$IMAGE" server --address :9000 >/dev/null
}
run_entry lake-1
run_entry lake-2
r=$(ready lake-1)
r2=$(ready lake-2)
if [ "$r" = ready ] && [ "$r2" = ready ]; then
  [ "$(code lake-2 PUT /hpools)" = 200 ] || ko "(h) bucket made"
  w=0
  for i in $(seq 1 "$N"); do
    [ "$(put lake-2 "/hpools/o$i" "o$i")" = 200 ] && same lake-1 "/hpools/o$i" "o$i" && w=$((w + 1))
  done
  [ "$w" = "$N" ] && ok "(h) two pools from QD_LAKE_POOLS: $N objects written through lake-2, read through lake-1" ||
    ko "(h) written through lake-2 and read through lake-1: $w of $N"
  docker logs "$P-lake-1" 2>&1 | grep -q 'RUSTFS_VOLUMES=https://lake-1:9000/data/{1...4} https://lake-2:9000/data/{1...4}$' &&
    ok "(h) RUSTFS_VOLUMES from QD_LAKE_POOLS" || ko "(h) RUSTFS_VOLUMES from QD_LAKE_POOLS"
else
  ko "(h) the entrypoints in pools: lake-1 $r, lake-2 $r2"
  logtail lake-1
  logtail lake-2
fi

[ "$FAILED" = 0 ] && echo "PASS" || echo "FAILED"
exit "$FAILED"
