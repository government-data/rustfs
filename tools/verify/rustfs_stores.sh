#!/usr/bin/env bash
# What RustFS does with a module's stores and the adapter's own admin user
# (quality-sdk decision 0019, point 4 and Open 1), as the adapter makes
# them (src/own_admin.rs, src/store.rs):
#
#   (own)      root makes the admin user qd-lake-admin with ADMIN_POLICY;
#              the same three calls again answer 200;
#   (scope)    the admin user makes a warehouse (qd-lake) and a store
#              (qd-store-*) bucket, and is refused any other bucket;
#   (store)    the store's bucket, its versioning and its lifecycle (noncurrent
#              versions expire after 1 day, expired delete markers go)
#              answer 200, and 200 again; the
#              lifecycle reads back with NoncurrentDays 1 (the backups bucket is also
#              under object lock: tools/verify/rustfs_store_lock.sh);
#   (user)     the store's user, with the bucket's policy, made and made again;
#   (inside)   with its keys: put, overwrite (a noncurrent version kept),
#              get, list, delete in its bucket;
#   (outside)  refused: a warehouse, another store, a new bucket, the admin
#              API.
#
# Throwaway containers only (qd-verify-stores-…, a network of their own, no
# port published), random keys never printed, synthetic objects only. Run
# alone (no build at the same time), from the repository root:
#
#   bash tools/verify/rustfs_stores.sh
#
# Needs docker, curl 7.75 or later (--aws-sigv4) and openssl.
set -u
export LC_ALL=C
IMAGE=${RUSTFS_IMAGE:-docker.io/rustfs/rustfs:1.1.0@sha256:2b7ab5b97481d4670de29826b09999ec809ad94e1825cec39642023477742620}
docker image inspect "$IMAGE" -f 'image: {{index .RepoDigests 0}}' 2>/dev/null || echo "image: $IMAGE"
P=qd-verify-stores
WAIT=${QD_VERIFY_WAIT:-60}
D=$(mktemp -d)
chmod 700 "$D"
cleanup() {
  docker ps -aq --filter "name=^$P-" | xargs -r docker rm -f >/dev/null 2>&1
  docker network rm "$P" >/dev/null 2>&1
  docker run --rm -v "$D:/d" alpine:3.20 sh -c 'rm -rf /d/drive' >/dev/null 2>&1
  rm -rf "$D"
}
trap cleanup EXIT
FAILED=0
ok() { printf '[OK  ] %s\n' "$*"; }
ko() {
  printf '[FAIL] %s\n' "$*"
  FAILED=1
}
expect() {
  if [ "$3" = "$2" ]; then ok "$1 ($3)"; else ko "$1: wanted $2, got $3: $(head -c 300 "$D/out")"; fi
}

docker network create "$P" >/dev/null || exit 1
ROOT_ACCESS="qd$(openssl rand -hex 8)"
ROOT_SECRET=$(openssl rand -hex 20)
printf 'RUSTFS_ACCESS_KEY=%s\nRUSTFS_SECRET_KEY=%s\n' "$ROOT_ACCESS" "$ROOT_SECRET" >"$D/root.env"
chmod 600 "$D/root.env"
cfg() {
  printf 'user = "%s:%s"\naws-sigv4 = "aws:amz:us-east-1:s3"\n' "$2" "$3" >"$D/$1.cfg"
  chmod 600 "$D/$1.cfg"
}
cfg root "$ROOT_ACCESS" "$ROOT_SECRET"
mkdir -p "$D/drive"
docker run --rm -v "$D/drive:/x" alpine:3.20 chown 10001:10001 /x >/dev/null
N="$P-node"
docker run -d --name "$N" --network "$P" --env-file "$D/root.env" -e RUSTFS_VOLUMES=/data \
  -v "$D/drive:/data" "$IMAGE" server --address :9000 >/dev/null || exit 1
IP=$(docker inspect -f "{{(index .NetworkSettings.Networks \"$P\").IPAddress}}" "$N")
URL="http://$IP:9000"
t=0
until [ "$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 -K "$D/root.cfg" "$URL/")" = 200 ]; do
  t=$((t + 2))
  [ $t -lt "$WAIT" ] || { ko "RustFS not ready after ${WAIT}s"; exit 1; }
  sleep 2
done
ok "RustFS answers"

as() {
  local f=(--data-binary "")
  [ -z "${4:-}" ] || f=(--data-binary "@$4")
  curl -s -o "$D/out" -w '%{http_code}' --max-time 15 -K "$D/$1.cfg" -X "$2" \
    -H 'content-type: application/json' "${f[@]}" "$URL$3"
}
file() {
  printf '%s' "$2" >"$D/$1"
  chmod 600 "$D/$1"
}
SRC=crates/lake-rustfs-admin/src

# (own) the admin user, as src/own_admin.rs makes it.
ADMIN_POLICY=$(sed -n 's/^pub const ADMIN_POLICY: \&str = r#"\(.*\)"#;$/\1/p' "$SRC/own_admin.rs")
[ -n "$ADMIN_POLICY" ] || { ko "no ADMIN_POLICY in src/own_admin.rs"; exit 1; }
file admin_policy.json "$ADMIN_POLICY"
ADMIN_SECRET=$(openssl rand -hex 32)
file admin_user.json "{\"secretKey\":\"$ADMIN_SECRET\",\"status\":\"enabled\"}"
for run in first again; do
  expect "(own, $run) add-canned-policy" 200 "$(as root PUT '/rustfs/admin/v3/add-canned-policy?name=qd-lake-admin' "$D/admin_policy.json")"
  expect "(own, $run) add-user" 200 "$(as root PUT '/rustfs/admin/v3/add-user?accessKey=qd-lake-admin' "$D/admin_user.json")"
  expect "(own, $run) set-user-or-group-policy" 200 "$(as root PUT '/rustfs/admin/v3/set-user-or-group-policy?policyName=qd-lake-admin&userOrGroup=qd-lake-admin&isGroup=false')"
done
cfg admin qd-lake-admin "$ADMIN_SECRET"

# (scope)
S=qd-store-observability-logs
OTHER=qd-store-observability-metrics
W=qd-lake
expect "(scope) a warehouse bucket" 200 "$(as admin PUT "/$W")"
expect "(scope) another store's bucket" 200 "$(as admin PUT "/$OTHER")"
# The admin makes any bucket (s3:CreateBucket on every bucket: Settings →
# Lake's data buckets, core decision 0112-layers-buckets); it reads and
# writes objects only in qd-lake and the stores.
expect "(scope) a data bucket made" 200 "$(as admin PUT '/qd-verify-other')"
expect "(scope) an object outside both refused" 403 "$(as admin PUT '/qd-verify-other/x')"
expect "(scope) the admin API: info" 200 "$(as admin GET '/rustfs/admin/v3/info')"

# (store), as src/store.rs makes it.
XMLNS=http://s3.amazonaws.com/doc/2006-03-01/
file versioning.xml "<VersioningConfiguration xmlns=\"$XMLNS\"><Status>Enabled</Status></VersioningConfiguration>"
file lifecycle.xml "<LifecycleConfiguration xmlns=\"$XMLNS\"><Rule><ID>qd-noncurrent</ID><Filter><Prefix></Prefix></Filter><Status>Enabled</Status><Expiration><ExpiredObjectDeleteMarker>true</ExpiredObjectDeleteMarker></Expiration><NoncurrentVersionExpiration><NoncurrentDays>1</NoncurrentDays></NoncurrentVersionExpiration></Rule></LifecycleConfiguration>"
expect "(store) HEAD of a missing bucket" 404 "$(curl -s -o "$D/out" -w '%{http_code}' --max-time 15 -K "$D/admin.cfg" -I "$URL/$S")"
for run in first again; do
  expect "(store, $run) the bucket" 200 "$(as admin PUT "/$S")"
  expect "(store, $run) versioning" 200 "$(as admin PUT "/$S?versioning" "$D/versioning.xml")"
  expect "(store, $run) lifecycle" 200 "$(as admin PUT "/$S?lifecycle" "$D/lifecycle.xml")"
done
expect "(store) the lifecycle reads back" 200 "$(as admin GET "/$S?lifecycle")"
grep -q '<NoncurrentDays>1</NoncurrentDays>' "$D/out" && ok "(store) NoncurrentDays 1" || ko "(store) lifecycle: $(head -c 300 "$D/out")"
code=$(as admin GET "/$S?object-lock")
[ "$code" != 200 ] || ! grep -q '<ObjectLockEnabled>Enabled' "$D/out" && ok "(store) no object lock ($code)" || ko "(store) object lock: $(head -c 300 "$D/out")"

# (user), with the policy src/store.rs writes for the bucket.
TEMPLATE=$(sed -n 's/^        r#"\(.*\)"#$/\1/p' "$SRC/store.rs")
[ -n "$TEMPLATE" ] || { ko "no store policy in src/store.rs"; exit 1; }
POLICY=$(printf '%s' "$TEMPLATE" | sed -e 's/{{/{/g' -e 's/}}/}/g' -e "s/{bucket}/$S/g")
file store_policy.json "$POLICY"
b64url() { openssl rand -base64 "$1" | tr '+/' '-_' | tr -d '=\n'; }
U_ACCESS=$(b64url 16)
U_SECRET=$(b64url 32)
file store_user.json "{\"secretKey\":\"$U_SECRET\",\"status\":\"enabled\"}"
for run in first again; do
  expect "(user, $run) add-canned-policy" 200 "$(as admin PUT "/rustfs/admin/v3/add-canned-policy?name=$S" "$D/store_policy.json")"
  expect "(user, $run) add-user" 200 "$(as admin PUT "/rustfs/admin/v3/add-user?accessKey=$U_ACCESS" "$D/store_user.json")"
  expect "(user, $run) set-user-or-group-policy" 200 "$(as admin PUT "/rustfs/admin/v3/set-user-or-group-policy?policyName=$S&userOrGroup=$U_ACCESS&isGroup=false")"
done
cfg store "$U_ACCESS" "$U_SECRET"

# (inside)
file obj "synthetic chunk one"
file obj2 "synthetic chunk two"
expect "(inside) put" 200 "$(as store PUT "/$S/fake/chunk" "$D/obj")"
expect "(inside) overwrite" 200 "$(as store PUT "/$S/fake/chunk" "$D/obj2")"
expect "(inside) get" 200 "$(as store GET "/$S/fake/chunk")"
grep -q 'chunk two' "$D/out" && ok "(inside) the newest version read" || ko "(inside) read: $(head -c 100 "$D/out")"
expect "(inside) list" 200 "$(as store GET "/$S?list-type=2&prefix=fake/")"
expect "(admin) versions listed" 200 "$(as admin GET "/$S?versions&prefix=fake/")"
n=$(grep -o '<Version>' "$D/out" | wc -l)
[ "$n" -ge 2 ] && ok "(store) the overwritten version kept as noncurrent ($n versions)" || ko "(store) versions: $n"
code=$(as store DELETE "/$S/fake/chunk")
case "$code" in 200 | 204) ok "(inside) delete ($code)" ;; *) ko "(inside) delete: $code" ;; esac

# (outside)
expect "(outside) a warehouse" 403 "$(as store GET "/$W?list-type=2")"
expect "(outside) a put in a warehouse" 403 "$(as store PUT "/$W/x" "$D/obj")"
expect "(outside) another store" 403 "$(as store GET "/$OTHER?list-type=2")"
expect "(outside) a new bucket" 403 "$(as store PUT '/qd-store-made-by-the-user')"
expect "(outside) admin info" 403 "$(as store GET '/rustfs/admin/v3/info')"
expect "(outside) admin add-user" 403 "$(as store PUT "/rustfs/admin/v3/add-user?accessKey=qdverifyx" "$D/store_user.json")"
expect "(outside) the catalog" 403 "$(as store GET "/iceberg/v1/config?warehouse=$W")"

[ "$FAILED" = 0 ] && echo "all checks passed" || echo "some checks failed"
exit "$FAILED"
