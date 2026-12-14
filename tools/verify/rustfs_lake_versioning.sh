#!/usr/bin/env bash
# What versioning does to the lake's warehouse bucket `qd-lake` (the user's
# ruling of 2026-12-13: versioned, noncurrent versions kept 7 days), with
# RustFS 1.0.7 and Trino 484 reading it through RustFS's Iceberg catalog as
# engine-trino does:
#
#   (settings)  the adapter's versioning and lifecycle (src/warehouse.rs:
#               rule `qd-noncurrent`, noncurrent versions after 7 days,
#               expired delete markers) answer 200 on a bucket that already
#               holds tables, again on a second run, and read back;
#   (tables)    with versioning on, Trino makes a schema and a table,
#               inserts, deletes, updates and reads them;
#   (maintain)  `optimize`, `expire_snapshots` and `remove_orphan_files`
#               (what the orchestrator's maintain runs) work, the table
#               reads the same afterwards, and the files they removed stay
#               as noncurrent versions behind delete markers: the space
#               comes back only once the lifecycle expires them;
#   (catalog)   RustFS's own table catalog (`.rustfs-table/`, not listed
#               over S3) still answers after all that;
#   (restore)   an object deleted by mistake comes back by deleting its
#               delete marker, and one overwritten by copying its earlier
#               version over it (the operator's path, rc or curl).
#
# Throwaway containers only (qd-verify-ver-*), random keys never printed,
# synthetic rows only. From the repository root:
#
#   bash tools/verify/rustfs_lake_versioning.sh
#
# Needs docker, curl 7.75 or later (--aws-sigv4) and openssl.
set -u
export LC_ALL=C
IMAGE=${RUSTFS_IMAGE:-docker.io/rustfs/rustfs:1.0.7@sha256:69bd3c4d8d79b74723bfd68c9fbd9085155d4d4b44a5a136d87502f3075cc68c}
TRINO_IMAGE=${TRINO_IMAGE:-trinodb/trino:484@sha256:2704eb53935af5e582d63d6033e9bf99d20c325e9b0e30b1016ef59a4773979f}
P=qd-verify-ver
PORT=${QD_VERIFY_PORT:-19420}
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
AK="qd$(openssl rand -hex 8)"
SK=$(openssl rand -hex 20)
printf 'user = "%s:%s"\naws-sigv4 = "aws:amz:us-east-1:s3"\n' "$AK" "$SK" >"$D/root.cfg"
printf 'RUSTFS_ACCESS_KEY=%s\nRUSTFS_SECRET_KEY=%s\nLAKE_ACCESS_KEY=%s\nLAKE_SECRET_KEY=%s\n' \
  "$AK" "$SK" "$AK" "$SK" >"$D/root.env"
chmod 600 "$D/root.cfg" "$D/root.env"
docker network create "$P" >/dev/null || exit 1
docker run -d --name "$P-rustfs" --network "$P" --network-alias qd-lake -p "127.0.0.1:$PORT:9000" \
  --env-file "$D/root.env" -e RUSTFS_OBS_LOGGER_LEVEL=warn "$IMAGE" server --address :9000 /data >/dev/null || exit 1
U=http://127.0.0.1:$PORT
for _ in $(seq 60); do curl -s -o /dev/null "$U/" && break; sleep 1; done
s3() {
  local m=$1 p=$2
  shift 2
  curl -s -o "$D/out" -w '%{http_code}' -K "$D/root.cfg" -X "$m" "$@" "$U$p"
}
B=qd-lake
NS='xmlns="http://s3.amazonaws.com/doc/2006-03-01/"'
# As the adapter writes them (src/replication.rs versioning_xml,
# lifecycle_xml).
VERSIONING="<VersioningConfiguration $NS><Status>Enabled</Status></VersioningConfiguration>"
LIFECYCLE="<LifecycleConfiguration $NS><Rule><ID>qd-noncurrent</ID><Filter><Prefix></Prefix></Filter><Status>Enabled</Status><Expiration><ExpiredObjectDeleteMarker>true</ExpiredObjectDeleteMarker></Expiration><NoncurrentVersionExpiration><NoncurrentDays>7</NoncurrentDays></NoncurrentVersionExpiration></Rule></LifecycleConfiguration>"

# The warehouse as the adapter makes it (src/warehouse.rs), unversioned
# first: an installation that had it before the ruling.
expect "bucket made" 200 "$(s3 PUT "/$B")"
expect "table bucket made" 200 "$(s3 PUT "/iceberg/v1/buckets/$B")"

mkdir -p "$D/etc/catalog"
cat >"$D/etc/catalog/lake.properties" <<'EOF'
connector.name=iceberg
iceberg.catalog.type=rest
iceberg.rest-catalog.uri=http://qd-lake:9000/iceberg
iceberg.rest-catalog.warehouse=qd-lake
iceberg.rest-catalog.security=SIGV4
iceberg.rest-catalog.signing-name=s3
iceberg.security=ALLOW_ALL
iceberg.expire-snapshots.min-retention=0s
iceberg.remove-orphan-files.min-retention=0s
fs.s3.enabled=true
fs.cache.enabled=false
s3.endpoint=http://qd-lake:9000
s3.region=us-east-1
s3.path-style-access=true
s3.aws-access-key=${ENV:LAKE_ACCESS_KEY}
s3.aws-secret-key=${ENV:LAKE_SECRET_KEY}
EOF
printf 'coordinator=true\nnode-scheduler.include-coordinator=true\nhttp-server.http.port=8080\ndiscovery.uri=http://localhost:8080\nquery.max-memory=700MB\nquery.max-memory-per-node=500MB\n' >"$D/etc/config.properties"
printf -- '-server\n-Xmx1200M\n-XX:+UseG1GC\n-XX:+ExitOnOutOfMemoryError\n-Djdk.attach.allowAttachSelf=true\n' >"$D/etc/jvm.config"
chmod -R a+rX "$D/etc"
docker run -d --name "$P-trino" --network "$P" --env-file "$D/root.env" --memory 2g \
  -v "$D/etc/catalog:/etc/trino/catalog:ro" -v "$D/etc/jvm.config:/etc/trino/jvm.config:ro" \
  -v "$D/etc/config.properties:/etc/trino/config.properties:ro" "$TRINO_IMAGE" >/dev/null || exit 1
for _ in $(seq 120); do
  docker exec "$P-trino" trino --execute 'SELECT 1' >/dev/null 2>&1 && break
  sleep 2
done
sql() { docker exec "$P-trino" trino --output-format TSV --execute "$1" 2>&1; }

# ran: a statement's output with its tag ("CREATE SCHEMA", "ALTER TABLE
# EXECUTE"…) and no "failed".
ran() {
  local out
  out=$(sql "$2")
  if printf '%s' "$out" | grep -q "failed"; then ko "$1: $(printf '%s' "$out" | head -c 300)"; else ok "$1"; fi
}
ran "(tables) schema" 'CREATE SCHEMA lake.ver'
sql 'CREATE TABLE lake.ver.c AS SELECT 1 AS id' >/dev/null
drop0=$(sql 'DROP TABLE lake.ver.c' | grep -c failed)
info "(catalog) DROP TABLE without versioning: $([ "$drop0" = 0 ] && echo dropped || echo refused)"
sql 'CREATE TABLE lake.ver.t (id bigint, v varchar)' >/dev/null
sql "INSERT INTO lake.ver.t SELECT x, 'a' FROM UNNEST(sequence(1, 1000)) AS u(x)" >/dev/null
expect "(tables) before versioning" 1000 "$(sql 'SELECT count(*) FROM lake.ver.t')"

expect "(settings) versioning" 200 "$(s3 PUT "/$B?versioning" --data-binary "$VERSIONING")"
expect "(settings) lifecycle" 200 "$(s3 PUT "/$B?lifecycle" --data-binary "$LIFECYCLE")"
expect "(settings) versioning again" 200 "$(s3 PUT "/$B?versioning" --data-binary "$VERSIONING")"
expect "(settings) lifecycle again" 200 "$(s3 PUT "/$B?lifecycle" --data-binary "$LIFECYCLE")"
s3 GET "/$B?versioning" >/dev/null
grep -q '<Status>Enabled</Status>' "$D/out" && ok "(settings) versioning reads Enabled" || ko "(settings) versioning: $(cat "$D/out")"
s3 GET "/$B?lifecycle" >/dev/null
grep -q '<NoncurrentDays>7</NoncurrentDays>' "$D/out" && ok "(settings) noncurrent 7 days" || ko "(settings) lifecycle: $(cat "$D/out")"
grep -q '<ExpiredObjectDeleteMarker>true</ExpiredObjectDeleteMarker>' "$D/out" &&
  ok "(settings) expired delete markers" || ko "(settings) delete markers: $(cat "$D/out")"
expect "(settings) table bucket again" 200 "$(s3 PUT "/iceberg/v1/buckets/$B")"

for i in 1 2 3; do
  sql "INSERT INTO lake.ver.t SELECT x, 'b$i' FROM UNNEST(sequence(1, 500)) AS u(x)" >/dev/null
done
sql 'DELETE FROM lake.ver.t WHERE id % 10 = 0' >/dev/null
sql "UPDATE lake.ver.t SET v = 'u' WHERE id % 10 = 1" >/dev/null
before=$(sql 'SELECT count(*), count_if(v = '"'u'"'), sum(id) FROM lake.ver.t')
expect "(tables) after writes" 2250 "$(printf '%s' "$before" | cut -f1)"
expect "(tables) after the update" 250 "$(printf '%s' "$before" | cut -f2)"
snaps=$(sql 'SELECT count(*) FROM lake.ver."t$snapshots"')
info "snapshots before maintain: $snaps"

# Versions and delete markers of the bucket now.
versions() {
  s3 GET "/$B?versions&max-keys=10000" >/dev/null
  printf '%s %s' "$(grep -o '<Version>' "$D/out" | wc -l)" "$(grep -o '<DeleteMarker>' "$D/out" | wc -l)"
}
read -r v0 m0 <<<"$(versions)"
info "before maintain: $v0 versions, $m0 delete markers"
ran "(maintain) optimize" 'ALTER TABLE lake.ver.t EXECUTE optimize'
ran "(maintain) expire_snapshots" "ALTER TABLE lake.ver.t EXECUTE expire_snapshots(retention_threshold => '0s')"
ran "(maintain) remove_orphan_files" "ALTER TABLE lake.ver.t EXECUTE remove_orphan_files(retention_threshold => '0s')"
expect "(maintain) reads the same" "$before" "$(sql 'SELECT count(*), count_if(v = '"'u'"'), sum(id) FROM lake.ver.t')"
expect "(maintain) one snapshot left" 1 "$(sql 'SELECT count(*) FROM lake.ver."t$snapshots"')"
read -r v1 m1 <<<"$(versions)"
info "after maintain: $v1 versions, $m1 delete markers"
[ "$m1" -gt "$m0" ] && ok "(maintain) removed files became delete markers, their data kept as noncurrent versions ($((m1 - m0)) markers)" ||
  ko "(maintain) no delete marker after expire/remove ($m0 -> $m1)"
s3 GET "/$B?list-type=2&max-keys=10000" >/dev/null
current=$(grep -o '<Key>' "$D/out" | wc -l)
info "current objects listed: $current (noncurrent kept until the lifecycle expires them)"

ran "(catalog) a second table" 'CREATE TABLE lake.ver.t2 AS SELECT * FROM lake.ver.t'
expect "(catalog) lists both" "$(printf 't\nt2')" "$(sql 'SHOW TABLES FROM lake.ver' | grep -v '^c$')"
drop1=$(sql 'DROP TABLE lake.ver.t2' | grep -c failed)
expect "(catalog) DROP TABLE answers as without versioning" "$drop0" "$drop1"
expect "(catalog) the first reads" 2250 "$(sql 'SELECT count(*) FROM lake.ver.t')"

# The operator's way back for an object (not a table: tables go back by
# their snapshots).
expect "(restore) put" 200 "$(s3 PUT "/$B/ops/note.txt" --data-binary 'first')"
expect "(restore) overwrite" 200 "$(s3 PUT "/$B/ops/note.txt" --data-binary 'second')"
s3 GET "/$B?versions&prefix=ops/" >/dev/null
first=$(tr '\n' ' ' <"$D/out" | grep -o '<Version>.*</Version>' | sed 's:</Version>:\n:g' |
  grep -v '<IsLatest>true</IsLatest>' | sed -n 's:.*<VersionId>\([^<]*\)</VersionId>.*:\1:p' | head -1)
[ -n "$first" ] && ok "(restore) the earlier version is listed" || ko "(restore) no earlier version: $(cat "$D/out")"
expect "(restore) copy it over" 200 "$(s3 PUT "/$B/ops/note.txt" -H "x-amz-copy-source: /$B/ops/note.txt?versionId=$first")"
s3 GET "/$B/ops/note.txt" >/dev/null
expect "(restore) overwritten one back" first "$(cat "$D/out")"
expect "(restore) delete by mistake" 204 "$(s3 DELETE "/$B/ops/note.txt")"
expect "(restore) gone" 404 "$(s3 GET "/$B/ops/note.txt")"
s3 GET "/$B?versions&prefix=ops/" >/dev/null
marker=$(tr '\n' ' ' <"$D/out" | grep -o '<DeleteMarker>.*</DeleteMarker>' |
  sed -n 's:.*<VersionId>\([^<]*\)</VersionId>.*:\1:p' | head -1)
[ -n "$marker" ] && ok "(restore) its delete marker is listed" || ko "(restore) no delete marker: $(cat "$D/out")"
expect "(restore) delete the marker" 204 "$(s3 DELETE "/$B/ops/note.txt?versionId=$marker")"
s3 GET "/$B/ops/note.txt" >/dev/null
expect "(restore) deleted one back" first "$(cat "$D/out")"

[ "$FAILED" = 0 ] && echo "ALL PASS" || echo "SOME FAILED"
exit "$FAILED"
