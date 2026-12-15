#!/usr/bin/env bash
# What RustFS does with the console's sign-in settings (quality-sdk decision
# 0009, its amendment of 2026-11-30): RustFS's OpenID environment, as
# compose.yml gives it, before the provider can be reached.
#
#   (start)    with RUSTFS_IDENTITY_OPENID_ENABLE=on and a discovery URL that
#              does not answer (the core not reachable yet), RustFS still
#              starts and answers S3 with the root keys;
#   (off)      without a client secret (RUSTFS_IDENTITY_OPENID_ENABLE=off),
#              the same;
#   (canned)   the policies RustFS has before anyone makes one: the names a
#              role claim may give (consoleAdmin, readwrite, readonly).
#
# Throwaway containers only (qd-verify-oidc-…, a network of their own, no port
# published), random keys never printed. Run alone (no build at the same
# time), from the repository root:
#
#   bash tools/verify/rustfs_console_oidc.sh
#
# Needs docker, curl 7.75 or later (--aws-sigv4) and openssl.
set -u
export LC_ALL=C
IMAGE=${RUSTFS_IMAGE:-docker.io/rustfs/rustfs:1.0.7@sha256:69bd3c4d8d79b74723bfd68c9fbd9085155d4d4b44a5a136d87502f3075cc68c}
docker image inspect "$IMAGE" -f 'image: {{index .RepoDigests 0}}' 2>/dev/null || echo "image: $IMAGE"
P=qd-verify-oidc
WAIT=${QD_VERIFY_WAIT:-60}
D=$(mktemp -d)
chmod 700 "$D"
cleanup() {
  docker ps -aq --filter "name=^$P-" | xargs -r docker rm -f >/dev/null 2>&1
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

docker network create "$P" >/dev/null || exit 1
ROOT_ACCESS="qd$(openssl rand -hex 8)"
ROOT_SECRET=$(openssl rand -hex 20)
printf 'RUSTFS_ACCESS_KEY=%s\nRUSTFS_SECRET_KEY=%s\n' "$ROOT_ACCESS" "$ROOT_SECRET" >"$D/root.env"
printf 'user = "%s:%s"\naws-sigv4 = "aws:amz:us-east-1:s3"\n' "$ROOT_ACCESS" "$ROOT_SECRET" >"$D/root.cfg"
chmod 600 "$D/root.env" "$D/root.cfg"

# node NAME ENABLE: RustFS with the OpenID settings of compose.yml, its
# provider at an address nothing answers on; its URL on stdout.
node() {
  local n="$P-$1"
  docker run -d --name "$n" --network "$P" --env-file "$D/root.env" -e RUSTFS_VOLUMES=/data \
    -e RUSTFS_IDENTITY_OPENID_ENABLE="$2" \
    -e RUSTFS_IDENTITY_OPENID_CONFIG_URL=https://qd.invalid/api/.well-known/openid-configuration \
    -e RUSTFS_IDENTITY_OPENID_CLIENT_ID=rustfs -e RUSTFS_IDENTITY_OPENID_CLIENT_SECRET=synthetic \
    -e RUSTFS_IDENTITY_OPENID_SCOPES=openid,profile,email \
    -e RUSTFS_IDENTITY_OPENID_REDIRECT_URI=https://qd.invalid/rustfs/admin/v3/oidc/callback/default \
    -e RUSTFS_IDENTITY_OPENID_REDIRECT_URI_DYNAMIC=off \
    -e RUSTFS_IDENTITY_OPENID_DISPLAY_NAME="Government Data" \
    -e RUSTFS_IDENTITY_OPENID_CLAIM_NAME=policy \
    -e RUSTFS_IDENTITY_OPENID_EMAIL_CLAIM=email -e RUSTFS_IDENTITY_OPENID_USERNAME_CLAIM=email \
    -e RUSTFS_OUTBOUND_ALLOW_ORIGINS=https://qd.invalid \
    --tmpfs /data:uid=10001,gid=10001 "$IMAGE" server --address :9000 --console-enable >/dev/null || return 1
  echo "http://$(docker inspect -f "{{(index .NetworkSettings.Networks \"$P\").IPAddress}}" "$n"):9000"
}
# answers URL: 200 once RustFS answers S3 with the root keys, within WAIT.
answers() {
  local t=0
  until [ "$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 -K "$D/root.cfg" "$1/")" = 200 ]; do
    t=$((t + 2))
    [ $t -lt "$WAIT" ] || return 1
    sleep 2
  done
}

for enable in on off; do
  url=$(node "$enable" "$enable") || { ko "($enable) RustFS did not start"; continue; }
  if answers "$url"; then
    ok "($enable) RustFS answers S3 with OpenID $enable and its provider unreachable"
  else
    ko "($enable) RustFS does not answer within ${WAIT}s: $(docker logs "$P-$enable" 2>&1 | tail -5)"
  fi
  [ "$enable" = on ] && ON_URL=$url
done

if [ -n "${ON_URL:-}" ]; then
  code=$(curl -s -o "$D/canned" -w '%{http_code}' --max-time 15 -K "$D/root.cfg" \
    "$ON_URL/rustfs/admin/v3/list-canned-policies")
  if [ "$code" = 200 ]; then
    for p in consoleAdmin readwrite readonly; do
      if grep -q "\"$p\"" "$D/canned"; then ok "(canned) $p is there"; else ko "(canned) no $p"; fi
    done
    echo "   (canned) every name: $(grep -o '"[A-Za-z]*"[[:space:]]*:[[:space:]]*{[[:space:]]*"Version"' "$D/canned" | cut -d'"' -f2 | tr '\n' ' ')"
  else
    ko "(canned) list-canned-policies answered $code: $(head -c 300 "$D/canned")"
  fi
fi

[ "$FAILED" = 0 ] && echo "all OK" || echo "FAILED"
exit "$FAILED"
