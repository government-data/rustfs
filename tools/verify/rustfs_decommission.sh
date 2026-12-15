#!/bin/bash
# How a pool of a lake-rustfs lake is taken out on RustFS 1.0.5, as
# compose/rustfs-drives.sh runs the nodes from the core's QD_LAKE_POOLS
# (TLS, client certificates between peers), and as the adapter asks for it
# (src/pools.rs):
#
#   (a) two pools, lake-1 and lake-2, four drives each, from
#       QD_LAKE_POOLS="lake-1:4 lake-2:4"; objects written through lake-1;
#   (b) pools/list: each pool's cmdline (the pattern the nodes are named
#       by), its sizes, its decommission status;
#   (c) a decommission of the second pool by its index, asked of lake-1
#       (not the pool's first node: RustFS hands it to lake-2), then
#       canceled: what the status says, whether the pool serves again;
#   (d) the adapter (src/pools.rs, the ignored test
#       the_adapter_reads_decommissions_and_cancels_a_pool in
#       tests/rustfs_live.rs) against lake-1: both pools read by their
#       nodes, a decommission started and canceled, started again to its
#       end, a second start and the last active pool's refused (409); then
#       every object intact through lake-1, none left on lake-2's drives;
#   (e) a second start while one is complete, and one of the first pool
#       while the second's is complete (what RustFS answers);
#   (f) lake-1 again with the second pool out of the list
#       (QD_LAKE_POOLS="lake-1:4", lake-2 stopped): it starts, every object
#       intact, new writes land;
#   (g) lake-1 again path style (no QD_LAKE_POOLS, LAKE_DRIVES=4): whether
#       a node that was named by URL starts so.
#
# Each node stands for a server: a container of its own on one network,
# reached by its name, resolving its own name to its loopback, presenting
# its own certificate of a throwaway CA (O=qd, OU=lake, its name the CN).
# Every drive is a Docker volume of one host disk (kept across a node's
# restart), so
# RUSTFS_UNSAFE_BYPASS_DISK_CHECK=true, as RustFS allows for tests only.
#
# Throwaway containers and volumes only (qs-verify-decom-…), random root
# keys never printed, synthetic objects. Run alone, from the repository
# root:
#
#   bash tools/verify/rustfs_decommission.sh
#
# Needs docker, openssl and cargo (the adapter's test runs on this host,
# reaching lake-1's port published on the loopback: outside a sandbox
# whose network is its own).
set -u
export LC_ALL=C
IMAGE=${RUSTFS_IMAGE:-docker.io/rustfs/rustfs:1.0.7@sha256:69bd3c4d8d79b74723bfd68c9fbd9085155d4d4b44a5a136d87502f3075cc68c}
P=qs-verify-decom
WAIT=${QD_VERIFY_WAIT:-120}
N=${QD_VERIFY_OBJECTS:-200}
D=$(mktemp -d)
chmod 700 "$D"
root="$(cd "$(dirname "$0")/../.." && pwd)"
cleanup() {
  docker ps -aq --filter "name=^$P-" | xargs -r docker rm -f >/dev/null 2>&1
  docker volume ls -q --filter "name=^$P-" | xargs -r docker volume rm >/dev/null 2>&1
  docker network rm "$P" >/dev/null 2>&1
  rm -rf "$D"
}
trap cleanup EXIT
docker ps -aq --filter "name=^$P-" | xargs -r docker rm -f >/dev/null 2>&1
docker volume ls -q --filter "name=^$P-" | xargs -r docker volume rm >/dev/null 2>&1
docker network rm "$P" >/dev/null 2>&1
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
  -subj "/CN=qs verify decom" -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign" -keyout "$D/ca.key" -out "$D/ca.crt" 2>/dev/null
cert() { # NAME: $D/tls-NAME/{cert,key}.pem
  local n=$1 t="$D/tls-$1"
  mkdir -p "$t"
  openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
    -subj "/O=qd/OU=lake/CN=$n" -keyout "$t/key.pem" -out "$t/req.csr" 2>/dev/null
  printf 'subjectAltName=DNS:%s,DNS:localhost\nextendedKeyUsage=serverAuth,clientAuth\nkeyUsage=critical,digitalSignature\n' "$n" >"$t/ext"
  openssl x509 -req -in "$t/req.csr" -CA "$D/ca.crt" -CAkey "$D/ca.key" -CAcreateserial \
    -days 1 -extfile "$t/ext" -out "$t/cert.pem" 2>/dev/null
  rm -f "$t/req.csr" "$t/ext"
}
for n in lake-1 lake-2 cli; do cert "$n"; done
printf 'RUSTFS_ACCESS_KEY=qs%s\nRUSTFS_SECRET_KEY=%s\n' "$(openssl rand -hex 8)" "$(openssl rand -hex 20)" >"$D/root.env"
mkdir -p "$D/objects"
for i in $(seq 1 "$N"); do openssl rand -out "$D/objects/o$i" $((16384 + i * 331)); done
# The entrypoints as compose.yml mounts them, readable by RustFS's user
# whatever the checkout's umask.
mkdir -p "$D/compose"
cp "$root/compose/rustfs-drives.sh" "$root/compose/rustfs-tls.sh" "$D/compose/"
# Read by RustFS's user (uid 10001) in the containers: throwaway files.
chmod -R a+rX "$D"

for n in lake-1 lake-2; do
  for x in 1 2 3 4; do docker run --rm -v "$P-$n-$x:/x" alpine:3 chown 10001:10001 /x >/dev/null; done
done

# run_entry NAME [ENV...]: the rustfs service as compose.yml runs it.
run_entry() {
  local n=$1 m="$D/machine-$1"
  shift
  docker rm -f "$P-$n" >/dev/null 2>&1
  mkdir -p "$m"
  cp "$D/ca.crt" "$m/ca.crt"
  cat "$D/tls-$n/cert.pem" "$D/tls-$n/key.pem" >"$m/machine.pem"
  chmod -R a+rX "$m"
  # /data a tmpfs, so that each drive's volume under it is a disk of its
  # own to rustfs-drives.sh (another device than /data) and outlives the
  # container.
  local v=(--tmpfs /data:uid=10001,gid=10001) e=()
  for x in 1 2 3 4; do v+=(-v "$P-$n-$x:/data/$x"); done
  for x in "$@"; do e+=(-e "$x"); done
  local publish=()
  [ "$n" != lake-1 ] || publish=(-p 127.0.0.1::9000)
  docker run -d --name "$P-$n" --hostname "$n" --network "$P" --network-alias "$n" --init "${publish[@]}" \
    --env-file "$D/root.env" -e LAKE_DRIVES=4 -e "QD_MACHINE_NAME=$n" "${e[@]}" \
    -e RUSTFS_TLS_PATH=/run/rustfs-tls -e RUSTFS_TLS_RELOAD_ENABLE=1 -e QD_RUSTFS_TLS_SOURCE=/run/qd-node \
    -e RUSTFS_OBS_LOGGER_LEVEL=warn -e RUSTFS_UNSAFE_BYPASS_DISK_CHECK=true --add-host "$n:127.0.0.1" \
    --tmpfs /run/rustfs-tls:uid=10001,gid=10001,mode=0700 "${v[@]}" -v "$m:/run/qd-node:ro" \
    -v "$D/compose/rustfs-drives.sh:/etc/qd/rustfs/drives.sh:ro" \
    -v "$D/compose/rustfs-tls.sh:/etc/qd/rustfs/tls.sh:ro" \
    --entrypoint /etc/qd/rustfs/drives.sh "$IMAGE" server --address :9000 >/dev/null
}
docker run -d --name "$P-cli" --network "$P" --entrypoint sleep -v "$D:/d:ro" "$IMAGE" infinity >/dev/null
curl_cli() { # curl arguments: signed with the root keys, the CA trusted
  docker exec "$P-cli" sh -c '. /d/root.env; exec curl -s --max-time 30 --cacert /d/ca.crt \
    --cert /d/tls-cli/cert.pem --key /d/tls-cli/key.pem \
    --user "$RUSTFS_ACCESS_KEY:$RUSTFS_SECRET_KEY" --aws-sigv4 "aws:amz:us-east-1:s3" "$@"' sh "$@"
}
code() { curl_cli -o /dev/null -w '%{http_code}' -X "$2" "https://$1:9000$3"; }
put() { curl_cli -o /dev/null -w '%{http_code}' -X PUT --data-binary "@/d/objects/$3" "https://$1:9000$2"; }
same() { [ "$(curl_cli "https://$1:9000$2" | sha256sum)" = "$(sha256sum <"$D/objects/$3")" ]; }
ready() {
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
intact() { # NODE PREFIX
  local good=0 i
  for i in $(seq 1 "$N"); do same "$1" "/decom/$2$i" "o$i" && good=$((good + 1)); done
  echo "$good"
}
logtail() { docker logs --tail 8 "$P-$1" 2>&1 | sed 's/^/         /' | cut -c1-400; }
on_drives() { # NODE: objects of bucket decom on each of its drives
  local x out=''
  for x in 1 2 3 4; do
    out="$out $(docker run --rm -v "$P-$1-$x:/x:ro" alpine:3 sh -c 'ls /x/decom 2>/dev/null | wc -l')"
  done
  echo "$out"
}
admin() { curl_cli "https://lake-1:9000/rustfs/admin/v3/$1"; }
status_of() { # INDEX: the pool's decommission fields, one line
  admin "pools/status?pool=$1&by-id=true" | tr -d '\n' |
    grep -o '"status":"[a-z_]*"\|"decommissionStatus":"[a-z_]*"\|"objectsDecommissioned":[0-9]*\|"bytesDecommissioned":[0-9]*\|"objectsDecommissionedFailed":[0-9]*\|"complete":[a-z]*\|"failed":[a-z]*\|"canceled":[a-z]*' |
    tr '\n' ' '
}

echo "== (a) two pools from QD_LAKE_POOLS"
run_entry lake-1 "QD_LAKE_POOLS=lake-1:4 lake-2:4"
run_entry lake-2 "QD_LAKE_POOLS=lake-1:4 lake-2:4"
r=$(ready lake-1)
r2=$(ready lake-2)
if [ "$r" != ready ] || [ "$r2" != ready ]; then
  ko "(a) two pools start: lake-1 $r, lake-2 $r2"
  logtail lake-1
  logtail lake-2
  exit 1
fi
[ "$(code lake-1 PUT /decom)" = 200 ] || ko "(a) bucket made"
w=0
for i in $(seq 1 "$N"); do [ "$(put lake-1 "/decom/o$i" "o$i")" = 200 ] && w=$((w + 1)); done
[ "$w" = "$N" ] && ok "(a) $N objects written through lake-1" || ko "(a) written: $w of $N"
note "(a) objects on lake-2's drives:$(on_drives lake-2)"

echo "== (b) pools/list"
list=$(admin pools/list | tr -d '\n')
note "(b) $(printf '%s' "$list" | grep -o '"id":[0-9]*,"cmdline":"[^"]*"\|"totalSize":[0-9]*\|"currentSize":[0-9]*\|"usedSize":[0-9]*' | tr '\n' ' ')"
printf '%s' "$list" | grep -q '"cmdline":"https://lake-2:9000/data/{1...4}"' &&
  ok "(b) the second pool's cmdline is its pattern" || ko "(b) the second pool's cmdline"

echo "== (c) decommission of pool 1, then cancel"
note "(c) start: $(code lake-1 POST '/rustfs/admin/v3/pools/decommission?pool=1&by-id=true')"
sleep 1
note "(c) status: $(status_of 1)"
note "(c) cancel: $(code lake-1 POST '/rustfs/admin/v3/pools/cancel?pool=1&by-id=true')"
sleep 3
st=$(status_of 1)
note "(c) after cancel: $st"
g=$(intact lake-1 o)
[ "$g" = "$N" ] && ok "(c) every object intact after the cancel" || ko "(c) intact after the cancel: $g of $N"
note "(c) clear: $(code lake-1 POST '/rustfs/admin/v3/pools/clear?pool=1&by-id=true')"
note "(c) after clear: $(status_of 1)"

echo "== (d) the adapter: read, decommission, cancel, decommission to its end"
cat "$D/tls-cli/cert.pem" "$D/tls-cli/key.pem" >"$D/cli.pem"
port=$(docker port "$P-lake-1" 9000/tcp | head -1 | sed 's/.*://')
if (cd "$root" && QD_VERIFY_LAKE_PORT=$port LAKE_CA_FILE="$D/ca.crt" LAKE_CLIENT_CERT_FILE="$D/cli.pem" \
  QD_VERIFY_ROOT_ENV="$D/root.env" cargo test -q -p lake-rustfs-admin --locked --test rustfs_live -- \
  --ignored the_adapter_reads_decommissions_and_cancels_a_pool --nocapture >"$D/adapter.out" 2>&1); then
  ok "(d) the adapter reads both pools, starts, cancels and ends a decommission, refuses a second and the last pool"
else
  ko "(d) the adapter's decommission"
fi
grep -E '^(pools|started|canceled|ended):|panicked|assert' "$D/adapter.out" | cut -c1-400 | sed 's/^/         /'
note "(d) $(status_of 1)"
g=$(intact lake-1 o)
[ "$g" = "$N" ] && ok "(d) every object intact through lake-1" || ko "(d) intact: $g of $N"
note "(d) objects left on lake-2's drives:$(on_drives lake-2)"
note "(d) decommission/status: $(admin decommission/status | tr -d '\n' | grep -o '"id":[0-9]*\|"status":"[a-z]*"\|"poolStatus":"[a-z]*"' | tr '\n' ' ')"
w=$(put lake-1 /decom/after o1)
note "(d) a write after it: $w"

echo "== (e) starts again, as RustFS words them"
note "(e) pool 1 again: $(curl_cli -X POST "https://lake-1:9000/rustfs/admin/v3/pools/decommission?pool=1&by-id=true" | tr -d '\n' | cut -c1-300)"
note "(e) pool 0 (the last one serving): $(curl_cli -X POST "https://lake-1:9000/rustfs/admin/v3/pools/decommission?pool=0&by-id=true" | tr -d '\n' | cut -c1-300)"
sleep 2
note "(e) pool 0 after: $(status_of 0)"
curl_cli -X POST -o /dev/null "https://lake-1:9000/rustfs/admin/v3/pools/cancel?pool=0&by-id=true"

echo "== (f) lake-1 alone, the second pool out of the list"
docker rm -f "$P-lake-2" >/dev/null
run_entry lake-1 "QD_LAKE_POOLS=lake-1:4"
r=$(ready lake-1)
if [ "$r" = ready ]; then
  g=$(intact lake-1 o)
  [ "$g" = "$N" ] && ok "(f) starts with one pool, every object intact" || ko "(f) intact: $g of $N"
  w=$(put lake-1 /decom/after2 o2)
  [ "$w" = 200 ] && ok "(f) new writes land" || ko "(f) a new write: $w"
  note "(f) pools/list: $(admin pools/list | tr -d '\n' | grep -o '"id":[0-9]*,"cmdline":"[^"]*"\|"status":"[a-z]*"' | tr '\n' ' ')"
else
  ko "(f) lake-1 alone starts: $r"
  logtail lake-1
fi

echo "== (g) lake-1 path style again"
run_entry lake-1
r=$(ready lake-1)
if [ "$r" = ready ]; then
  note "(g) a node named by URL starts path style: objects intact $(intact lake-1 o) of $N"
else
  note "(g) a node named by URL does not start path style: $r"
  logtail lake-1
fi

[ "$FAILED" = 0 ] && echo "PASS" || echo "FAILED"
exit "$FAILED"
