#!/usr/bin/env bash
# A warehouse's replication with the replica's own admin user (core decision
# 0078, amendment of 2026-12-01; quality-sdk decision 0019, Open 1): the
# core sends the replica's root keys and the main lake's adapter derives the
# replica's qd-lake-admin from them (src/own_admin.rs), keeping nothing.
#
#   (own)       on each lake, root makes qd-lake-admin with ADMIN_POLICY and
#               the secret derived from that lake's root keys, as the
#               adapter derives it (HMAC-SHA256 of "qd-lake-admin/1:" and the
#               root access key, under the root secret);
#   (replica)   the derived replica admin makes the replica's bucket with
#               object lock and its default retention, as
#               src/replication.rs does;
#   (source)    the main admin sets versioning, the lifecycle, the remote
#               target with the replica's derived admin keys, and the rule;
#   (copied)    an object written to the main lake reaches the replica;
#   (twice)     every step answers 200 again on a second run.
#
# Throwaway containers only (qd-verify-replown-…, a network of their own, no
# port published), random keys never printed, a synthetic object only. Run
# alone (no build at the same time, no qd-dev- platform), from the
# repository root:
#
#   bash tools/verify/rustfs_replication_own_admin.sh
#
# Needs docker, curl 7.75 or later (--aws-sigv4) and openssl.
set -u
export LC_ALL=C
IMAGE=${RUSTFS_IMAGE:-docker.io/rustfs/rustfs:1.0.7@sha256:69bd3c4d8d79b74723bfd68c9fbd9085155d4d4b44a5a136d87502f3075cc68c}
if docker ps -q --filter 'name=^qd-dev-' | grep -q .; then
  echo "qd-dev- containers are running: stop the dev platform first" >&2
  exit 2
fi
docker image inspect "$IMAGE" -f 'image: {{index .RepoDigests 0}}' 2>/dev/null || echo "image: $IMAGE"
P=qd-verify-replown
WAIT=${QD_VERIFY_WAIT:-60}
D=$(mktemp -d)
chmod 700 "$D"
cleanup() {
  docker ps -aq --filter "name=^$P-" | xargs -r docker rm -f >/dev/null 2>&1
  docker network rm "$P" >/dev/null 2>&1
  docker run --rm -v "$D:/d" alpine:3.20 sh -c 'rm -rf /d/main /d/replica' >/dev/null 2>&1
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
file() {
  printf '%s' "$2" >"$D/$1"
  chmod 600 "$D/$1"
}
cfg() {
  printf 'user = "%s:%s"\naws-sigv4 = "aws:amz:us-east-1:s3"\n' "$2" "$3" >"$D/$1.cfg"
  chmod 600 "$D/$1.cfg"
}
# The admin secret the adapter derives from root keys (src/own_admin.rs).
derive() { printf 'qd-lake-admin/1:%s' "$1" | openssl dgst -sha256 -hmac "$2" -r | cut -d' ' -f1; }

docker network create "$P" >/dev/null || exit 1
declare -A URL
for lake in main replica; do
  access="qd$(openssl rand -hex 8)"
  secret=$(openssl rand -hex 20)
  printf 'RUSTFS_ACCESS_KEY=%s\nRUSTFS_SECRET_KEY=%s\n' "$access" "$secret" >"$D/$lake.env"
  chmod 600 "$D/$lake.env"
  cfg "$lake-root" "$access" "$secret"
  cfg "$lake-admin" qd-lake-admin "$(derive "$access" "$secret")"
  file "$lake-admin-user.json" "{\"secretKey\":\"$(derive "$access" "$secret")\",\"status\":\"enabled\"}"
  mkdir -p "$D/$lake"
  docker run --rm -v "$D/$lake:/x" alpine:3.20 chown 10001:10001 /x >/dev/null
  docker run -d --name "$P-$lake" --network "$P" --env-file "$D/$lake.env" -e RUSTFS_VOLUMES=/data \
    -v "$D/$lake:/data" "$IMAGE" server --address :9000 >/dev/null || exit 1
  ip=$(docker inspect -f "{{(index .NetworkSettings.Networks \"$P\").IPAddress}}" "$P-$lake")
  URL[$lake]="http://$ip:9000"
done
for lake in main replica; do
  t=0
  until [ "$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 -K "$D/$lake-root.cfg" "${URL[$lake]}/")" = 200 ]; do
    t=$((t + 2))
    [ $t -lt "$WAIT" ] || { ko "RustFS $lake not ready after ${WAIT}s"; exit 1; }
    sleep 2
  done
  ok "RustFS $lake answers"
done

# as <lake> <who> <method> <path> [<body file>] [<header>]
as() {
  local f=(--data-binary "")
  [ -z "${5:-}" ] || f=(--data-binary "@$5")
  local h=(-H 'content-type: application/json')
  [ -z "${6:-}" ] || h+=(-H "$6")
  curl -s -o "$D/out" -w '%{http_code}' --max-time 15 -K "$D/$1-$2.cfg" -X "$3" \
    "${h[@]}" "${f[@]}" "${URL[$1]}$4"
}
SRC=crates/lake-rustfs-admin/src

# (own)
ADMIN_POLICY=$(sed -n 's/^pub const ADMIN_POLICY: \&str = r#"\(.*\)"#;$/\1/p' "$SRC/own_admin.rs")
[ -n "$ADMIN_POLICY" ] || { ko "no ADMIN_POLICY in src/own_admin.rs"; exit 1; }
file admin_policy.json "$ADMIN_POLICY"
for lake in main replica; do
  expect "(own, $lake) add-canned-policy" 200 "$(as "$lake" root PUT '/rustfs/admin/v3/add-canned-policy?name=qd-lake-admin' "$D/admin_policy.json")"
  expect "(own, $lake) add-user" 200 "$(as "$lake" root PUT '/rustfs/admin/v3/add-user?accessKey=qd-lake-admin' "$D/$lake-admin-user.json")"
  expect "(own, $lake) set-user-or-group-policy" 200 "$(as "$lake" root PUT '/rustfs/admin/v3/set-user-or-group-policy?policyName=qd-lake-admin&userOrGroup=qd-lake-admin&isGroup=false')"
done

W=qd-lake
XMLNS=http://s3.amazonaws.com/doc/2006-03-01/
file retention.xml "<ObjectLockConfiguration xmlns=\"$XMLNS\"><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>COMPLIANCE</Mode><Days>30</Days></DefaultRetention></Rule></ObjectLockConfiguration>"
file versioning.xml "<VersioningConfiguration xmlns=\"$XMLNS\"><Status>Enabled</Status></VersioningConfiguration>"
file lifecycle.xml "<LifecycleConfiguration xmlns=\"$XMLNS\"><Rule><ID>qd-noncurrent</ID><Filter><Prefix></Prefix></Filter><Status>Enabled</Status><NoncurrentVersionExpiration><NoncurrentDays>7</NoncurrentDays></NoncurrentVersionExpiration></Rule></LifecycleConfiguration>"
REPLICA_HOST=${URL[replica]#http://}
REPLICA_SECRET=$(sed -n 's/.*"secretKey":"\([^"]*\)".*/\1/p' "$D/replica-admin-user.json")
file target.json "{\"endpoint\":\"$REPLICA_HOST\",\"secure\":false,\"targetbucket\":\"$W\",\"type\":\"replication\",\"region\":\"us-east-1\",\"credentials\":{\"accessKey\":\"qd-lake-admin\",\"secretKey\":\"$REPLICA_SECRET\"}}"
expect "(source) the warehouse" 200 "$(as main admin PUT "/$W")"
for run in first again; do
  # (replica)
  expect "(replica, $run) the bucket with object lock" 200 "$(as replica admin PUT "/$W" '' 'x-amz-bucket-object-lock-enabled: true')"
  expect "(replica, $run) the default retention" 200 "$(as replica admin PUT "/$W?object-lock" "$D/retention.xml")"
  # (source)
  expect "(source, $run) versioning" 200 "$(as main admin PUT "/$W?versioning" "$D/versioning.xml")"
  expect "(source, $run) lifecycle" 200 "$(as main admin PUT "/$W?lifecycle" "$D/lifecycle.xml")"
  expect "(source, $run) the remote target with the replica's derived admin" 200 "$(as main admin PUT "/rustfs/admin/v3/set-remote-target?bucket=$W" "$D/target.json")"
  ARN=$(tr -d '"' <"$D/out")
  case "$ARN" in arn:*) ok "(source, $run) an ARN answered" ;; *) ko "(source, $run) no ARN: $(head -c 200 "$D/out")" ;; esac
  file rule.xml "<ReplicationConfiguration xmlns=\"$XMLNS\"><Role>$ARN</Role><Rule><ID>qd-replica</ID><Status>Enabled</Status><Priority>1</Priority><Filter><Prefix></Prefix></Filter><DeleteMarkerReplication><Status>Disabled</Status></DeleteMarkerReplication><Destination><Bucket>$ARN</Bucket></Destination></Rule></ReplicationConfiguration>"
  expect "(source, $run) the rule" 200 "$(as main admin PUT "/$W?replication" "$D/rule.xml")"
done

# (copied)
file obj "a synthetic object"
expect "(copied) put on the main lake" 200 "$(as main admin PUT "/$W/fake/object" "$D/obj")"
t=0
until [ "$(as replica admin GET "/$W/fake/object")" = 200 ]; do
  t=$((t + 2))
  [ $t -lt "$WAIT" ] || break
  sleep 2
done
if grep -q 'a synthetic object' "$D/out"; then ok "(copied) the object reached the replica (${t}s)"; else ko "(copied) not on the replica after ${t}s: $(head -c 200 "$D/out")"; fi

[ "$FAILED" = 0 ] && echo "all checks passed" || echo "some checks failed"
exit "$FAILED"
