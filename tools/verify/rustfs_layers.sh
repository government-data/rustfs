#!/usr/bin/env bash
# Layers buckets (quality decision 0114, amendment of 2026-12-22, later:
# layers per bucket), with RustFS 1.0.7 and Trino 484, every call as the
# adapter makes it (src/layers.rs, src/own_admin.rs, src/data_buckets.rs):
#
#   (own)       the adapter's own admin user (ADMIN_POLICY) makes two data
#               buckets table buckets, sets their versioning, reads and
#               rewrites their lifecycle and lists their namespaces;
#   (lifecycle) a rule expiring current objects after days and one on a
#               date are taken off, a noncurrent-versions rule stays (the document
#               src/layers.rs strip_current writes); RustFS takes it;
#   (engine)    each bucket's engine user (policy qd-engine-<bucket>, its
#               own keys) makes a schema and a table, writes and reads them
#               through Trino's Iceberg REST catalog on its bucket;
#   (apart)     a catalog with one bucket's key on the other bucket's
#               warehouse is refused, reading and writing; its objects too;
#   (remove)    remove-user and remove-canned-policy take the user off;
#   (maint)     RustFS's own table maintenance (per-table config, its
#               scheduler and worker routes): what it does to a table with
#               old snapshots and history.expire.max-snapshot-age-ms set.
#
# Throwaway containers only (qd-verify-layers-*), random keys never
# printed, synthetic rows only. From the repository root:
#
#   bash tools/verify/rustfs_layers.sh
#
# Needs docker, curl 7.75 or later (--aws-sigv4), openssl and python3.
set -u
export LC_ALL=C
IMAGE=${RUSTFS_IMAGE:-docker.io/rustfs/rustfs:1.1.0@sha256:2b7ab5b97481d4670de29826b09999ec809ad94e1825cec39642023477742620}
TRINO_IMAGE=${TRINO_IMAGE:-trinodb/trino:484@sha256:2704eb53935af5e582d63d6033e9bf99d20c325e9b0e30b1016ef59a4773979f}
P=qd-verify-layers
MAINT_WAIT=${QD_VERIFY_MAINT_WAIT:-120}
D=$(mktemp -d)
chmod 700 "$D"
cleanup() {
  docker rm -f "$P-rustfs" "$P-trino" >/dev/null 2>&1
  docker network rm "$P" >/dev/null 2>&1
  rm -rf "$D"
}
trap cleanup EXIT
FAILED=0
ok() { printf '[OK  ] %s\n' "$*"; }
ko() {
  printf '[FAIL] %s\n' "$*"
  FAILED=1
}
info() { printf '[INFO] %s\n' "$*"; }
expect() {
  if [ "$3" = "$2" ]; then ok "$1 ($3)"; else ko "$1: wanted $2, got $3: $(head -c 300 "$D/out")"; fi
}
cfg() {
  printf 'user = "%s:%s"\naws-sigv4 = "aws:amz:us-east-1:s3"\n' "$2" "$3" >"$D/$1.cfg"
  chmod 600 "$D/$1.cfg"
}
file() {
  printf '%s' "$2" >"$D/$1"
  chmod 600 "$D/$1"
}
ROOT_ACCESS="qd$(openssl rand -hex 8)"
ROOT_SECRET=$(openssl rand -hex 20)
cfg root "$ROOT_ACCESS" "$ROOT_SECRET"
printf 'RUSTFS_ACCESS_KEY=%s\nRUSTFS_SECRET_KEY=%s\n' "$ROOT_ACCESS" "$ROOT_SECRET" >"$D/root.env"
chmod 600 "$D/root.env"
docker network create "$P" >/dev/null || exit 1
docker run -d --name "$P-rustfs" --network "$P" --network-alias qd-lake --env-file "$D/root.env" \
  -e RUSTFS_OBS_LOGGER_LEVEL=warn -e RUSTFS_TABLE_MAINTENANCE_SCHEDULER_ENABLED=true \
  -e RUSTFS_TABLE_MAINTENANCE_SCHEDULER_BUCKETS=datos-a -e RUSTFS_TABLE_MAINTENANCE_SCHEDULER_INTERVAL_SECONDS=30 \
  "$IMAGE" server --address :9000 /data >/dev/null || exit 1
IP=$(docker inspect -f "{{(index .NetworkSettings.Networks \"$P\").IPAddress}}" "$P-rustfs")
URL="http://$IP:9000"
for _ in $(seq 60); do [ "$(curl -s -o /dev/null -w '%{http_code}' -K "$D/root.cfg" "$URL/")" = 200 ] && break; sleep 1; done
as() {
  local f=(--data-binary "")
  [ -z "${4:-}" ] || f=(--data-binary "@$4")
  curl -s -o "$D/out" -w '%{http_code}' --max-time 30 -K "$D/$1.cfg" -X "$2" \
    -H 'content-type: application/json' "${f[@]}" "$URL$3"
}
SRC=crates/lake-rustfs-admin/src
NS='xmlns="http://s3.amazonaws.com/doc/2006-03-01/"'

ADMIN_POLICY=$(sed -n 's/^pub const ADMIN_POLICY: \&str = r#"\(.*\)"#;$/\1/p' "$SRC/own_admin.rs")
ENGINE_POLICY=$(sed -n 's/^pub const QUERY_ENGINE_POLICY: \&str = r#"\(.*\)"#;$/\1/p' "$SRC/credentials.rs")
[ -n "$ADMIN_POLICY" ] && [ -n "$ENGINE_POLICY" ] || { ko "policies not found in src/"; exit 1; }
file admin_policy.json "$ADMIN_POLICY"
ADMIN_SECRET=$(openssl rand -hex 32)
file admin_user.json "{\"secretKey\":\"$ADMIN_SECRET\",\"status\":\"enabled\"}"
as root PUT '/rustfs/admin/v3/add-canned-policy?name=qd-lake-admin' "$D/admin_policy.json" >/dev/null
as root PUT '/rustfs/admin/v3/add-user?accessKey=qd-lake-admin' "$D/admin_user.json" >/dev/null
expect "(own) the adapter's admin user" 200 "$(as root PUT '/rustfs/admin/v3/set-user-or-group-policy?policyName=qd-lake-admin&userOrGroup=qd-lake-admin&isGroup=false')"
cfg admin qd-lake-admin "$ADMIN_SECRET"

code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 30 -K "$D/admin.cfg" -I "$URL/datos-a")
expect "(own) HEAD of a bucket not there refused to the admin (the adapter lists buckets instead)" 403 "$code"
for b in datos-a datos-b; do
  expect "(own) $b made" 200 "$(as admin PUT "/$b")"
  expect "(own) $b table bucket" 200 "$(as admin PUT "/iceberg/v1/buckets/$b")"
  file v.xml "<VersioningConfiguration $NS><Status>Enabled</Status></VersioningConfiguration>"
  expect "(own) $b versioning" 200 "$(as admin PUT "/$b?versioning" "$D/v.xml")"
done
expect "(own) table bucket again" 200 "$(as admin PUT "/iceberg/v1/buckets/datos-a")"

# (lifecycle) as an administrator could leave it in the console.
file lc.xml "<LifecycleConfiguration $NS><Rule><ID>rot</ID><Filter><Prefix></Prefix></Filter><Status>Enabled</Status><Expiration><Days>30</Days></Expiration><NoncurrentVersionExpiration><NoncurrentDays>7</NoncurrentDays></NoncurrentVersionExpiration></Rule><Rule><ID>end</ID><Filter><Prefix>x/</Prefix></Filter><Status>Enabled</Status><Expiration><Date>2030-01-01T00:00:00Z</Date></Expiration></Rule></LifecycleConfiguration>"
expect "(lifecycle) a rule on current objects set on a table bucket" 200 "$(as admin PUT "/datos-a?lifecycle" "$D/lc.xml")"
expect "(lifecycle) the admin reads it" 200 "$(as admin GET "/datos-a?lifecycle")"
# strip_current's output for this document (src/layers.rs tests the function itself).
file kept.xml "<LifecycleConfiguration $NS><Rule><ID>rot</ID><Filter><Prefix></Prefix></Filter><Status>Enabled</Status><NoncurrentVersionExpiration><NoncurrentDays>7</NoncurrentDays></NoncurrentVersionExpiration></Rule></LifecycleConfiguration>"
expect "(lifecycle) the admin writes what is kept" 200 "$(as admin PUT "/datos-a?lifecycle" "$D/kept.xml")"
as admin GET "/datos-a?lifecycle" >/dev/null
if grep -q '<NoncurrentDays>7</NoncurrentDays>' "$D/out" && ! grep -q '<Days>30</Days>\|<Date>' "$D/out"; then
  ok "(lifecycle) noncurrent rule kept, current ones gone"
else ko "(lifecycle) read back: $(cat "$D/out")"; fi
code=$(as admin DELETE "/datos-b?lifecycle")
case "$code" in 200 | 204 | 404) ok "(lifecycle) the admin deletes a lifecycle ($code)" ;; *) ko "(lifecycle) delete: $code $(cat "$D/out")" ;; esac
expect "(own) admin reads no object of a data bucket" 403 "$(as admin GET "/datos-a?list-type=2")"

# (engine) one user per bucket, its own keys.
for b in a b; do
  AK="qde$(openssl rand -hex 8)"
  SK=$(openssl rand -hex 20)
  eval "AK_$b=$AK SK_$b=$SK"
  cfg "engine_$b" "$AK" "$SK"
  file "pol_$b.json" "${ENGINE_POLICY//qd-lake/datos-$b}"
  file "user_$b.json" "{\"secretKey\":\"$SK\",\"status\":\"enabled\"}"
  expect "(engine) policy qd-engine-datos-$b" 200 "$(as admin PUT "/rustfs/admin/v3/add-canned-policy?name=qd-engine-datos-$b" "$D/pol_$b.json")"
  expect "(engine) user of datos-$b" 200 "$(as admin PUT "/rustfs/admin/v3/add-user?accessKey=$AK" "$D/user_$b.json")"
  expect "(engine) attached" 200 "$(as admin PUT "/rustfs/admin/v3/set-user-or-group-policy?policyName=qd-engine-datos-$b&userOrGroup=$AK&isGroup=false")"
done
expect "(apart) a's key lists datos-a" 200 "$(as engine_a GET "/datos-a?list-type=2")"
expect "(apart) a's key lists not datos-b" 403 "$(as engine_a GET "/datos-b?list-type=2")"
expect "(apart) a's key writes not datos-b" 403 "$(as engine_a PUT "/datos-b/x.txt")"
expect "(apart) a's key reads not qd-lake's catalog" 403 "$(as engine_a GET "/iceberg/v1/datos-b/namespaces")"

mkdir -p "$D/etc/catalog"
catalog() { # name warehouse key-letter
  cat >"$D/etc/catalog/$1.properties" <<EOF
connector.name=iceberg
iceberg.catalog.type=rest
iceberg.rest-catalog.uri=http://qd-lake:9000/iceberg
iceberg.rest-catalog.warehouse=$2
iceberg.rest-catalog.security=SIGV4
iceberg.rest-catalog.signing-name=s3
iceberg.security=ALLOW_ALL
fs.s3.enabled=true
fs.cache.enabled=false
s3.endpoint=http://qd-lake:9000
s3.region=us-east-1
s3.path-style-access=true
s3.aws-access-key=\${ENV:AK_$3}
s3.aws-secret-key=\${ENV:SK_$3}
EOF
}
catalog lake_datos_a datos-a a
catalog lake_datos_b datos-b b
catalog cross datos-b a
printf 'AK_a=%s\nSK_a=%s\nAK_b=%s\nSK_b=%s\n' "$AK_a" "$SK_a" "$AK_b" "$SK_b" >"$D/trino.env"
chmod 600 "$D/trino.env"
printf 'coordinator=true\nnode-scheduler.include-coordinator=true\nhttp-server.http.port=8080\ndiscovery.uri=http://localhost:8080\nquery.max-memory=700MB\nquery.max-memory-per-node=500MB\n' >"$D/etc/config.properties"
printf -- '-server\n-Xmx1200M\n-XX:+UseG1GC\n-Djdk.attach.allowAttachSelf=true\n' >"$D/etc/jvm.config"
chmod -R a+rX "$D/etc"
chmod a+r "$D/trino.env"
docker run -d --name "$P-trino" --network "$P" --env-file "$D/trino.env" --memory 2g \
  -v "$D/etc/catalog:/etc/trino/catalog:ro" -v "$D/etc/jvm.config:/etc/trino/jvm.config:ro" \
  -v "$D/etc/config.properties:/etc/trino/config.properties:ro" "$TRINO_IMAGE" >/dev/null || exit 1
for _ in $(seq 120); do docker exec "$P-trino" trino --execute 'SELECT 1' >/dev/null 2>&1 && break; sleep 2; done
sql() { docker exec "$P-trino" trino --output-format TSV --execute "$1" 2>&1; }
for b in a b; do
  sql "CREATE SCHEMA lake_datos_$b.d_$b" >/dev/null
  sql "CREATE TABLE lake_datos_$b.d_$b.t AS SELECT x AS id FROM UNNEST(sequence(1, 100)) u(x)" >/dev/null
  expect "(engine) datos-$b's table through its own key" 100 "$(sql "SELECT count(*) FROM lake_datos_$b.d_$b.t")"
done
out=$(sql "SELECT count(*) FROM cross.d_b.t")
if printf '%s' "$out" | grep -qiE 'denied|forbidden|403|failed'; then ok "(apart) a's key on datos-b's warehouse refused"; else ko "(apart) cross read: $out"; fi
out=$(sql "CREATE SCHEMA cross.sneak")
if printf '%s' "$out" | grep -qiE 'denied|forbidden|403|failed'; then ok "(apart) a's key makes no schema in datos-b"; else ko "(apart) cross schema: $out"; fi
expect "(own) namespaces listed" 200 "$(as admin GET "/iceberg/v1/datos-a/namespaces")"
grep -q '"d_a"' "$D/out" && ok "(own) datos-a holds d_a" || ko "(own) namespaces: $(cat "$D/out")"

# (maint) RustFS's own table maintenance.
for i in 1 2 3 4 5; do sql "INSERT INTO lake_datos_a.d_a.t VALUES ($i)" >/dev/null; done
snaps0=$(sql 'SELECT count(*) FROM lake_datos_a.d_a."t$snapshots"')
T=/iceberg/v1/datos-a/namespaces/d_a/tables/t
file props.json '{"requirements":[],"updates":[{"action":"set-properties","updates":{"history.expire.max-snapshot-age-ms":"1000","history.expire.min-snapshots-to-keep":"1"}}]}'
expect "(maint) snapshot age set on the table" 200 "$(as engine_a POST "$T" "$D/props.json")"
file mcfg.json '{"version":1,"retain-recent-metadata-files":1,"delete-enabled":true,"background-enabled":true,"worker-paused":false,"worker-lease-timeout-seconds":60,"max-retry-attempts":1,"retry-initial-backoff-seconds":5,"retry-max-backoff-seconds":30,"quarantine-enabled":false,"quarantine-retention-seconds":0}'
expect "(maint) config put" 200 "$(as admin PUT "$T/maintenance/config" "$D/mcfg.json")"
file run.json '{}'
as admin POST "$T/maintenance/scheduler/run" "$D/run.json" >/dev/null
file worker.json '{"worker-id":"qd-verify"}'
as admin POST "$T/maintenance/worker/run" "$D/worker.json" >/dev/null
info "(maint) worker run: $(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); j=d.get("job",d); print(j.get("status"), j.get("operation"))' "$D/out" 2>/dev/null)"
t=0
while [ $t -lt "$MAINT_WAIT" ]; do sleep 10; t=$((t + 10)); done
as admin GET "$T/maintenance/scheduler" >/dev/null
info "(maint) after ${MAINT_WAIT}s: $(python3 -c '
import json,sys; d=json.load(open(sys.argv[1]))
jobs=[(t["status"],t["operation"],[e["action"] for e in t["audit-events"]][-1]) for t in d["audit_timeline"][:4]]
print(d["status"], jobs)' "$D/out" 2>/dev/null)"
snaps1=$(sql 'SELECT count(*) FROM lake_datos_a.d_a."t$snapshots"')
info "(maint) snapshots before $snaps0, after $snaps1 (max age 1 s, min 1 kept)"
if [ "$snaps1" -lt "$snaps0" ]; then ok "(maint) RustFS expired snapshots"; else info "(maint) RustFS expired no snapshot"; fi

# (remove)
expect "(remove) user" 200 "$(as admin DELETE "/rustfs/admin/v3/remove-user?accessKey=$AK_b")"
expect "(remove) policy" 200 "$(as admin DELETE "/rustfs/admin/v3/remove-canned-policy?name=qd-engine-datos-b")"
code=$(as engine_b GET "/datos-b?list-type=2")
[ "$code" = 403 ] && ok "(remove) its key refused ($code)" || ko "(remove) its key: $code"

[ "$FAILED" = 0 ] && echo "ALL PASS" || echo "SOME FAILED"
exit "$FAILED"
