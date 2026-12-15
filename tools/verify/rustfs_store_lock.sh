#!/usr/bin/env bash
# What RustFS 1.0.5 does with the installation's backups bucket under S3
# Object Lock (sdk decision 0034, amendment of 2026-12-10), as the adapter
# sets it (src/store.rs: versioning, then a COMPLIANCE default retention):
#
#   (lock)     on a versioned bucket made without lock, PUT ?object-lock
#              with COMPLIANCE and a number of days answers 200 and reads back;
#   (put)      a plain signed PUT (no Content-MD5) gets the retention;
#   (marker)   a DELETE without a version answers 204 (a delete marker): the
#              agent's retention still works;
#   (version)  deleting the locked version is refused to root, with
#              x-amz-bypass-governance-retention too;
#   (shorten)  shortening its retention is refused;
#   (suspend)  suspending versioning is refused;
#   (bucket)   deleting the bucket is refused (not empty), with a force
#              header too;
#   (rule)     an administrator may take the default rule off (new objects
#              only): the adapter sets it again at every call.
#
# Throwaway container only (qd-verify-lock), random keys never printed,
# synthetic objects only. From the repository root:
#
#   bash tools/verify/rustfs_store_lock.sh
#
# Needs docker, curl 7.75 or later (--aws-sigv4) and openssl.
set -u
export LC_ALL=C
IMAGE=${RUSTFS_IMAGE:-docker.io/rustfs/rustfs:1.0.7@sha256:69bd3c4d8d79b74723bfd68c9fbd9085155d4d4b44a5a136d87502f3075cc68c}
docker image inspect "$IMAGE" -f 'image: {{index .RepoDigests 0}}' 2>/dev/null || echo "image: $IMAGE"
P=qd-verify-lock
PORT=${QD_VERIFY_PORT:-19410}
D=$(mktemp -d)
chmod 700 "$D"
cleanup() {
  docker rm -f "$P" >/dev/null 2>&1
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
AK="qd$(openssl rand -hex 8)"
SK=$(openssl rand -hex 20)
printf 'user = "%s:%s"\naws-sigv4 = "aws:amz:us-east-1:s3"\n' "$AK" "$SK" >"$D/root.cfg"
chmod 600 "$D/root.cfg"
printf 'RUSTFS_ACCESS_KEY=%s\nRUSTFS_SECRET_KEY=%s\n' "$AK" "$SK" >"$D/root.env"
chmod 600 "$D/root.env"
docker run -d --name "$P" -p "127.0.0.1:$PORT:9000" --env-file "$D/root.env" "$IMAGE" \
  server --address :9000 /data >/dev/null || exit 1
U=http://127.0.0.1:$PORT
for _ in $(seq 60); do curl -s -o /dev/null "$U/" && break; sleep 1; done
# s3 METHOD PATH [curl args…]: the status, the body in $D/out.
s3() {
  local m=$1 p=$2
  shift 2
  curl -s -o "$D/out" -w '%{http_code}' -K "$D/root.cfg" -X "$m" "$@" "$U$p"
}
B=qd-store-core-backups
NS='xmlns="http://s3.amazonaws.com/doc/2006-03-01/"'
expect "bucket made" 200 "$(s3 PUT "/$B")"
expect "versioning" 200 "$(s3 PUT "/$B?versioning" --data-binary "<VersioningConfiguration $NS><Status>Enabled</Status></VersioningConfiguration>")"
LOCK="<ObjectLockConfiguration $NS><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>COMPLIANCE</Mode><Days>1</Days></DefaultRetention></Rule></ObjectLockConfiguration>"
expect "(lock) default retention set" 200 "$(s3 PUT "/$B?object-lock" --data-binary "$LOCK")"
s3 GET "/$B?object-lock" >/dev/null
if grep -q "<Mode>COMPLIANCE</Mode>" "$D/out"; then ok "(lock) reads back COMPLIANCE"; else ko "(lock) reads back: $(cat "$D/out")"; fi
LIFECYCLE="<LifecycleConfiguration $NS><Rule><ID>qd-noncurrent</ID><Filter><Prefix></Prefix></Filter><Status>Enabled</Status><Expiration><ExpiredObjectDeleteMarker>true</ExpiredObjectDeleteMarker></Expiration><NoncurrentVersionExpiration><NoncurrentDays>1</NoncurrentDays></NoncurrentVersionExpiration></Rule></LifecycleConfiguration>"
expect "(lock) the stores' lifecycle on a locked bucket" 200 "$(s3 PUT "/$B?lifecycle" --data-binary "$LIFECYCLE")"
expect "(lock) set again" 200 "$(s3 PUT "/$B?object-lock" --data-binary "$LOCK")"
expect "(put) a plain PUT" 200 "$(s3 PUT "/$B/copy/data/1.qdb" --data-binary 'synthetic part')"
s3 GET "/$B?versions" >/dev/null
V=$(sed -n 's:.*<Version>.*<VersionId>\([^<]*\)</VersionId>.*:\1:p' "$D/out" | head -1)
[ -n "$V" ] && ok "(put) a version" || ko "(put) no version: $(cat "$D/out")"
curl -s -D "$D/head" -o /dev/null -K "$D/root.cfg" -I "$U/$B/copy/data/1.qdb"
if grep -qi '^x-amz-object-lock-mode: *COMPLIANCE' "$D/head"; then ok "(put) under COMPLIANCE"; else ko "(put) lock mode: $(cat "$D/head")"; fi
expect "(marker) delete without a version" 204 "$(s3 DELETE "/$B/copy/data/1.qdb")"
expect "(version) delete the version, root" 403 "$(s3 DELETE "/$B/copy/data/1.qdb?versionId=$V")"
expect "(version) with bypass" 403 "$(s3 DELETE "/$B/copy/data/1.qdb?versionId=$V" -H 'x-amz-bypass-governance-retention: true')"
expect "(shorten) retention" 403 "$(s3 PUT "/$B/copy/data/1.qdb?retention&versionId=$V" --data-binary "<Retention $NS><Mode>GOVERNANCE</Mode><RetainUntilDate>2020-01-01T00:00:00Z</RetainUntilDate></Retention>")"
code=$(s3 PUT "/$B?versioning" --data-binary "<VersioningConfiguration $NS><Status>Suspended</Status></VersioningConfiguration>")
[ "$code" != 200 ] && ok "(suspend) refused ($code)" || ko "(suspend) answered 200"
code=$(s3 DELETE "/$B")
[ "$code" != 204 ] && [ "$code" != 200 ] && ok "(bucket) delete refused ($code)" || ko "(bucket) deleted ($code)"
code=$(s3 DELETE "/$B" -H 'x-rustfs-force-delete: true')
[ "$code" != 204 ] && [ "$code" != 200 ] && ok "(bucket) forced delete refused ($code)" || ko "(bucket) forced deleted ($code)"
s3 GET "/$B?versions" >/dev/null
grep -q "<VersionId>$V</VersionId>" "$D/out" && ok "the version is still there" || ko "the version is gone"
expect "(rule) taken off" 200 "$(s3 PUT "/$B?object-lock" --data-binary "<ObjectLockConfiguration $NS><ObjectLockEnabled>Enabled</ObjectLockEnabled></ObjectLockConfiguration>")"
expect "(rule) set again" 200 "$(s3 PUT "/$B?object-lock" --data-binary "$LOCK")"
[ "$FAILED" = 0 ] && echo "ALL PASS" || echo "SOME FAILED"
exit "$FAILED"
