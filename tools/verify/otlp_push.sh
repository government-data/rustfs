#!/usr/bin/env bash
# Checks that RustFS's OTLP metrics reach the machine's OTLP receiver, the
# observability module's Alloy (government-data/grafana), offline, with
# invented keys only:
#
#   GRAFANA_DIR=<a checkout of government-data/grafana> tools/verify/otlp_push.sh
#
# Runs `rustfs` and `gate` from this checkout's compose.yml as the project
# qs-verify-otlp, with a throwaway CA and machine certificate, and beside
# them, as that module's compose runs them, on the host's network: its
# `otlp-gate` (Traefik with GRAFANA_DIR's config/gate, on
# host.docker.internal:4318, a client certificate of the CA required) and
# Alloy, whose receiver listens on the host's loopback behind it, its OTLP
# blocks read from GRAFANA_DIR's config/alloy/config.alloy as they are. Alloy's remote write
# goes to a Prometheus on the host's loopback (its remote-write receiver)
# instead of Mimir. It shows:
#   - the gate publishes 9000 alone (4318 is on the lake's networks);
#   - RustFS's push, through the gate, lands in Prometheus: the names
#     config.alloy keeps, with `vm`, and none of the labels it drops;
#   - the otlp-gate refuses a push without a client certificate and passes
#     one with a certificate of the CA to Alloy's receiver.
# Run it alone (no build at the same time); everything is removed in a trap.
set -euo pipefail
root="$(cd "$(dirname "$0")/../.." && pwd)"
: "${GRAFANA_DIR:?set GRAFANA_DIR to a checkout of government-data/grafana}"
ALLOY_CONFIG="$GRAFANA_DIR/config/alloy/config.alloy"
P=qs-verify-otlp
W="$(mktemp -d)"
# The compose files from a copy every user reads: the services run as uid
# 10001, and a checkout made under a umask of 027 or 077 hides them.
mkdir -p "$W/src"
tar -C "$root" -cf - compose.yml compose | tar -C "$W/src" -xf -
chmod -R a+rX "$W/src"
root="$W/src"
export IMAGE_RUSTFS="${IMAGE_RUSTFS:-docker.io/rustfs/rustfs:1.1.0@sha256:2b7ab5b97481d4670de29826b09999ec809ad94e1825cec39642023477742620}"
export IMAGE_GATE="${IMAGE_GATE:-traefik:v3.7.13}"
export IMAGE_ADMIN=unused
ALLOY="${ALLOY_IMAGE:-grafana/alloy:v1.21.3}"
PROM="${PROM_IMAGE:-prom/prometheus:v3.5.0}"
CURL=curlimages/curl:8.11.1
HELPER=alpine:3.20
RUSTFS_ACCESS_KEY="qsverify$(openssl rand -hex 6)" RUSTFS_SECRET_KEY="$(openssl rand -hex 20)"
export RUSTFS_ACCESS_KEY RUSTFS_SECRET_KEY
export QD_MACHINE_NAME=qs-verify-lake-1 QD_MACHINE_DIR="$W/machine" QD_SECRETS_DIR="$W/secrets"
export QD_CORE_NAME=qs-verify-core QD_CORE_ADDR=192.0.2.1
export QD_LAKE_CHECK_URL="https://lakegate.$QD_CORE_NAME/health"
export RUSTFS_BIND=127.0.0.1 RUSTFS_PORT=19101
GW="$(docker network inspect bridge -f '{{(index .IPAM.Config 0).Gateway}}')"
failed=0

dc() { docker compose --project-name "$P" --project-directory "$root" --file "$root/compose.yml" "$@"; }
ok() { echo "PASS $*"; }
bad() {
  echo "FAIL $*"
  failed=1
}
cleanup() {
  dc down -v --remove-orphans >/dev/null 2>&1 || true
  docker rm -f "$P-alloy" "$P-otlp-gate" "$P-prometheus" >/dev/null 2>&1 || true
  docker run --rm -v "$W:/w" --entrypoint find "$HELPER" /w -mindepth 1 -delete >/dev/null 2>&1 || true
  case "$W" in */tmp.*) rmdir -- "$W" 2>/dev/null || true ;; esac
}
trap cleanup EXIT

[ -s "$ALLOY_CONFIG" ] || {
  echo "no $ALLOY_CONFIG"
  exit 2
}

# A CA, the lake machine's certificate (machine.pem: certificate then key)
# and a client's; readable by the containers' uid 10001.
mkdir -p "$W/machine" "$W/client" "$W/secrets" "$W/alloy"
cert() { # name dir
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$2/key.pem" \
    -subj "/CN=$1" -out "$2/req.csr" 2>/dev/null
  printf 'subjectAltName=DNS:%s\nextendedKeyUsage=serverAuth,clientAuth\n' "$1" >"$2/ext"
  openssl x509 -req -in "$2/req.csr" -CA "$W/ca.crt" -CAkey "$W/ca.key" -CAcreateserial \
    -days 1 -extfile "$2/ext" -out "$2/cert.pem" 2>/dev/null
}
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$W/ca.key" \
  -subj "/CN=qs-verify CA" -days 1 -out "$W/ca.crt" 2>/dev/null
cert "$QD_MACHINE_NAME" "$W/machine"
cat "$W/machine/cert.pem" "$W/machine/key.pem" >"$W/machine/machine.pem"
cp "$W/ca.crt" "$W/machine/ca.crt"
cert qs-verify-client "$W/client"
cp "$W/ca.crt" "$W/client/ca.crt"
echo "qs-verify-secret-$RANDOM" >"$W/secrets/oidc-people-secret"

# Alloy's OTLP blocks as config.alloy has them; its remote write to the
# Prometheus below, plain HTTP on the host's loopback.
PORT=$(python3 -I -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')
APORT=$(python3 -I -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')
block() { awk -v h="$1" '$0 == h {p=1} p {print} p && /^}/ {exit}' "$ALLOY_CONFIG"; }
{
  block 'otelcol.receiver.otlp "machine" {'
  block 'otelcol.exporter.prometheus "otlp" {'
  block 'prometheus.relabel "otlp" {'
  cat <<EOF
prometheus.remote_write "master" {
  external_labels = { vm = sys.env("QD_VM") }
  endpoint {
    url = "http://127.0.0.1:$PORT/api/v1/write"
  }
}
EOF
} >"$W/alloy/config.alloy"
if [ "$(grep -c '^otelcol\.\|^prometheus\.relabel' "$W/alloy/config.alloy")" = 3 ]; then
  ok "the three OTLP blocks read from config.alloy"
else bad "the OTLP blocks in $ALLOY_CONFIG"; fi
chmod -R a+rX "$W"

docker run -d --name "$P-prometheus" --network host --user 65534 "$PROM" \
  --config.file=/etc/prometheus/prometheus.yml --storage.tsdb.path=/tmp/prometheus \
  --web.listen-address="127.0.0.1:$PORT" --web.enable-remote-write-receiver >/dev/null
docker run -d --name "$P-alloy" --network host --user 10001:10001 \
  --add-host host.docker.internal:host-gateway -e QD_VM="$QD_MACHINE_NAME" \
  -v "$W/alloy:/etc/qd-alloy:ro" -v "$W/machine:/run/qd-node:ro" --tmpfs /tmp \
  "$ALLOY" run --server.http.listen-addr="127.0.0.1:$APORT" --storage.path=/tmp/alloy \
  --disable-reporting /etc/qd-alloy >/dev/null

mkdir -p "$W/gate"
cp "$GRAFANA_DIR"/config/gate/otlp-entrypoint.sh "$GRAFANA_DIR"/config/gate/otlp.yml \
  "$GRAFANA_DIR"/config/gate/revoked.sh "$W/gate/"
chmod -R a+rX "$W/gate"
docker run -d --name "$P-otlp-gate" --network host --user 10001:10001 --init --read-only \
  --add-host host.docker.internal:host-gateway \
  --tmpfs /run/qd-gate:uid=10001,gid=10001,mode=0700 \
  -v "$W/gate:/etc/qd/gate:ro" -v "$W/machine:/run/qd-node:ro" \
  --entrypoint /etc/qd/gate/otlp-entrypoint.sh "$IMAGE_GATE" >/dev/null

if ! dc up -d --wait --wait-timeout 180 rustfs gate >/dev/null 2>&1; then
  bad "rustfs and gate up"
  dc logs rustfs gate | tail -20
  exit 1
fi
ok "rustfs and gate up"
ports="$(docker port "$P-gate-1" | sort | tr '\n' ' ')"
case "$ports" in "9000/tcp -> 127.0.0.1:$RUSTFS_PORT ") ok "the gate publishes 9000 alone: $ports" ;;
*) bad "the gate's published ports: $ports" ;; esac

# The otlp-gate at the bridge's address, as the gate reaches it (from the
# host's network: a host firewall may drop a container's packets to the
# host).
push() { # extra curl arguments
  docker run --rm --network host --add-host "$QD_MACHINE_NAME:$GW" -v "$W/client:/c:ro" "$CURL" \
    -s -o /dev/null -w '%{http_code}' --max-time 10 --cacert /c/ca.crt \
    -H 'content-type: application/json' -d '{}' "$@" "https://$QD_MACHINE_NAME:4318/v1/metrics" || true
}
code="$(push)"
case "$code" in 200) bad "the otlp-gate took a push with no client certificate" ;;
*) ok "no client certificate: refused ($code)" ;; esac
code="$(push --cert /c/cert.pem --key /c/key.pem)"
[ "$code" = 200 ] && ok "a client certificate of the CA: taken" || bad "a push with a client certificate: $code"

q() { curl -fsS --get "http://127.0.0.1:$PORT/api/v1/query" --data-urlencode "query=$1"; }
names=""
for _ in $(seq 1 45); do
  names="$(q 'count by (__name__) ({__name__=~"rustfs_.+"})' 2>/dev/null |
    python3 -I -c 'import json,sys; print(" ".join(sorted(r["metric"]["__name__"] for r in json.load(sys.stdin)["data"]["result"])))' 2>/dev/null || true)"
  case "$names" in *rustfs_cluster_capacity_usable_total_bytes*) break ;; esac
  sleep 4
done
echo "   names in Prometheus: $names"
case "$names" in *rustfs_cluster_capacity_usable_total_bytes*rustfs_cluster_capacity_free_bytes* | *rustfs_cluster_capacity_free_bytes*rustfs_cluster_capacity_usable_total_bytes*)
  ok "RustFS's push reached Alloy and its remote write" ;;
*) bad "RustFS's capacity series in Prometheus" ;; esac
labels="$(q '{__name__=~"rustfs_.+"}' 2>/dev/null | python3 -I -c '
import json, sys
print(" ".join(sorted({k for r in json.load(sys.stdin)["data"]["result"] for k in r["metric"]})))' 2>/dev/null || true)"
echo "   label names: $labels"
case " $labels " in *" vm "*) ok "every series carries vm" ;; *) bad "no vm label" ;; esac
extra="$(tr ' ' '\n' <<<"$labels" | grep -vxE '__name__|job|instance|api|method|status_class|pool|drive|le|vm' | tr '\n' ' ' || true)"
[ -z "$extra" ] && ok "no label config.alloy drops" || bad "labels config.alloy should drop: $extra"
vm="$(q 'rustfs_cluster_capacity_usable_total_bytes' 2>/dev/null | python3 -I -c '
import json, sys
print(" ".join(sorted("%s/%s/%s" % (r["metric"].get("vm"), r["metric"].get("job"), r["metric"].get("instance")) for r in json.load(sys.stdin)["data"]["result"])))' 2>/dev/null || true)"
echo "   vm/job/instance of the capacity: $vm"

if [ "$failed" = 0 ]; then echo "every check passed"; else
  docker logs "$P-alloy" 2>&1 | tail -5
  docker logs "$P-otlp-gate" 2>&1 | tail -5
  dc logs gate | tail -5
  echo "a check failed"
  exit 1
fi
