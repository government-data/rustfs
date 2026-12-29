#!/bin/bash
# Shared by the lake labs (rustfs_move.sh, rustfs_expand.sh): sourced,
# never run. Every container, volume and the
# network are named "$P-…" and removed by `lab_cleanup` (the scripts' trap).
#
# Each node stands for a machine: a container of its own on one network,
# reached by its name (network aliases), presenting its own certificate of a
# throwaway CA (O=qd, OU=lake, its names as DNS names) to its peers and
# requiring theirs, as compose/rustfs-drives.sh and rustfs-tls.sh run it.
# Each node has ONE drive: a size-limited tmpfs volume (QD_VERIFY_DRIVE,
# 256m), kept by a holder container across the node's recreation, so
# RUSTFS_UNSAFE_BYPASS_DISK_CHECK=true, as RustFS allows for tests only.
#
# Needs: P, IMAGE set by the caller; docker and openssl.
LAB=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
D=$(mktemp -d)
chmod 700 "$D"
CTL_IMAGE=qs-verify-ctl:local
FAILED=0
ok() { printf '[OK  ] %s\n' "$*"; }
ko() {
  printf '[FAIL] %s\n' "$*"
  FAILED=1
}
note() { printf '[INFO] %s\n' "$*"; }

lab_cleanup() {
  if [ -n "${QD_VERIFY_KEEP:-}" ]; then
    echo "kept: $P-* (secrets in $D)"
    return
  fi
  docker ps -aq --filter "name=^$P-" | xargs -r docker rm -f >/dev/null 2>&1
  docker volume ls -q --filter "name=^$P-" | xargs -r docker volume rm >/dev/null 2>&1
  docker network ls -q --filter "name=^$P" | xargs -r docker network rm >/dev/null 2>&1
  [ -n "${QD_VERIFY_KEEP_IMAGE:-}" ] || docker image rm "$CTL_IMAGE" >/dev/null 2>&1
  rm -rf "$D"
}

lab_up() { # the network, the CA, the root keys, the control container
  lab_cleanup_quiet
  docker network create "$P" >/dev/null || exit 1
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 1 \
    -subj "/CN=qs verify lake" -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign" -keyout "$D/ca.key" -out "$D/ca.crt" 2>/dev/null
  cert cli
  printf 'RUSTFS_ACCESS_KEY=qs%s\nRUSTFS_SECRET_KEY=%s\n' "$(openssl rand -hex 8)" "$(openssl rand -hex 20)" >"$D/root.env"
  chmod -R a+rX "$D"
  docker image inspect "$CTL_IMAGE" >/dev/null 2>&1 ||
    docker build -q -t "$CTL_IMAGE" "$LAB" >/dev/null || exit 1
  docker run -d --name "$P-ctl" --network "$P" -v "$D:/d:ro" -v "$LAB:/w:ro" \
    -e PYTHONUNBUFFERED=1 -e PYTHONDONTWRITEBYTECODE=1 "$CTL_IMAGE" sleep infinity >/dev/null
}
lab_cleanup_quiet() {
  docker ps -aq --filter "name=^$P-" | xargs -r docker rm -f >/dev/null 2>&1
  docker volume ls -q --filter "name=^$P-" | xargs -r docker volume rm >/dev/null 2>&1
  docker network ls -q --filter "name=^$P" | xargs -r docker network rm >/dev/null 2>&1
}

cert() { # NAME [MORE DNS NAMES…]: $D/tls-NAME with RustFS's file names
  local n=$1 t="$D/tls-$1" san="DNS:$1" ou=${CERT_OU:-lake}
  shift
  for x in "$@"; do san="$san,DNS:$x"; done
  mkdir -p "$t"
  openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
    -subj "/O=qd/OU=$ou/CN=$n" -keyout "$t/rustfs_key.pem" -out "$t/req.csr" 2>/dev/null
  printf 'subjectAltName=%s\nextendedKeyUsage=serverAuth,clientAuth\nkeyUsage=critical,digitalSignature\n' "$san" >"$t/ext"
  openssl x509 -req -in "$t/req.csr" -CA "$D/ca.crt" -CAkey "$D/ca.key" -CAcreateserial \
    -days 1 -extfile "$t/ext" -out "$t/rustfs_cert.pem" 2>/dev/null
  cp "$D/ca.crt" "$t/ca.crt"
  cp "$D/ca.crt" "$t/client_ca.crt"
  cp "$t/rustfs_cert.pem" "$t/client_cert.pem"
  cp "$t/rustfs_key.pem" "$t/client_key.pem"
  cat "$t/rustfs_cert.pem" "$t/rustfs_key.pem" >"$t/machine.pem"
  rm -f "$t/req.csr" "$t/ext"
  chmod -R a+rX "$t"
}

drive() { # NAME…: a tmpfs drive per node, kept by the holder
  local m=() n
  for n in "$@"; do
    docker volume create --driver local --opt type=tmpfs --opt device=tmpfs \
      --opt "o=size=${QD_VERIFY_DRIVE:-256m},uid=10001,gid=10001,mode=0750" "$P-d-$n" >/dev/null
  done
  for n in $(docker volume ls -q --filter "name=^$P-d-"); do m+=(-v "$n:/h/${n#"$P-d-"}"); done
  docker rm -f "$P-hold" >/dev/null 2>&1
  docker run -d --name "$P-hold" "${m[@]}" alpine:3 sleep infinity >/dev/null
}

# node NAME 'RUSTFS_VOLUMES' [ALIAS…]: RustFS on its one drive, TLS with
# client certificates required, the CA trusted and its certificate
# presented to its peers; its own name on its loopback when it is named by
# URL (a pool's node). Recreated when it runs.
node() {
  local n=$1 v=$2 a=(--network-alias "$n") own=()
  shift 2
  for x in "$@"; do a+=(--network-alias "$x"); done
  case "$v" in https://*) own=(--add-host "$n:127.0.0.1") ;; esac
  docker rm -f "$P-$n" >/dev/null 2>&1
  # RustFS 1.1.0 rewrites its startup configuration file (RUSTFS_CONFIG_FILE)
  # when a pool hot-reload commits: written here with the list it starts
  # with, in a tmpfs of its own, as compose/rustfs-drives.sh does.
  docker run -d --name "$P-$n" --hostname "$n" --network "$P" "${a[@]}" "${own[@]}" \
    --memory "${QD_VERIFY_NODE_MEMORY:-700m}" --env-file "$D/root.env" -e "RUSTFS_VOLUMES=$v" \
    -e RUSTFS_UNSAFE_BYPASS_DISK_CHECK=true -e RUSTFS_TLS_PATH=/tls -e RUSTFS_SERVER_MTLS_ENABLE=1 \
    -e RUSTFS_OBS_LOGGER_LEVEL=warn -v "$D/tls-$n:/tls:ro" -v "$P-d-$n:/data/1" \
    -e RUSTFS_CONFIG_FILE=/run/rustfs-cfg/rustfs.env --tmpfs /run/rustfs-cfg:uid=10001,gid=10001,mode=0700 \
    --entrypoint sh "$IMAGE" -c 'printf "RUSTFS_VOLUMES=\"%s\"\n" "$RUSTFS_VOLUMES" >"$RUSTFS_CONFIG_FILE"
exec /etc/rustfs/entrypoint.sh server --address :9000' >/dev/null
}

stop() { for n in "$@"; do docker rm -f "$P-$n" >/dev/null 2>&1; done; }
py() { docker exec -i "$P-ctl" python3 /w/lab.py "$@"; }
logtail() { docker logs --tail "${2:-6}" "$P-$1" 2>&1 | sed 's/^/         /' | cut -c1-300; }
ready() { # NODE [SECS]: until a signed ListBuckets answers 200 through it
  py ready "$1" "${2:-120}"
}

# gate NAME NODE…: the lake's way in as compose/lake-gate.sh and the lake
# proxies make it, a Traefik presenting the client's certificate to the
# nodes, spreading over every NODE with an active health check
# (/health every 2 s) and passing a refused or failed request to
# another node; rewritten in place (Traefik watches the file) when called
# again with other nodes. Reached as http://NAME:9000.
gate() {
  local g=$1 servers=""
  shift
  for n in "$@"; do servers="$servers          - url: \"https://$n:9000\"
"; done
  mkdir -p "$D/gate-$g"
  cat >"$D/gate-$g/.dyn.yml" <<YML
http:
  routers:
    lake:
      entryPoints: [lake]
      rule: "PathPrefix(\`/\`)"
      middlewares: [again]
      service: lake
  middlewares:
    again:
      retry:
        attempts: 3
        initialInterval: 200ms
  services:
    lake:
      loadBalancer:
        serversTransport: lake
        healthCheck:
          path: ${GATE_HEALTH:-/health}
          interval: 2s
          timeout: 2s
        servers:
$servers
  serversTransports:
    lake:
      serverName: qd-lake
      rootCAs: [/d/ca.crt]
      certificates:
        - certFile: /d/tls-cli/client_cert.pem
          keyFile: /d/tls-cli/client_key.pem
      forwardingTimeouts:
        dialTimeout: 2s
        responseHeaderTimeout: 60s
        idleConnTimeout: 30s
YML
  chmod a+r "$D/gate-$g/.dyn.yml"
  mv -f "$D/gate-$g/.dyn.yml" "$D/gate-$g/dyn.yml"
  if ! docker ps -q --filter "name=^$P-$g\$" | grep -q .; then
    docker run -d --name "$P-$g" --network "$P" --network-alias "$g" -v "$D:/d:ro" \
      "${GATE_IMAGE:-traefik:v3.7.13}" --providers.file.directory="/d/gate-$g" \
      --providers.file.watch=true --entrypoints.lake.address=:9000 \
      --entrypoints.lake.transport.respondingTimeouts.readTimeout=0s \
      --log.level=ERROR >/dev/null
  fi
}

# --- Machines as an installation runs them ----------------------------------
# machine NAME ROLE [POOLS]: a lake machine as compose.yml runs it, with the
# module's own scripts: RustFS (compose/rustfs-drives.sh, rustfs-tls.sh) on
# its one drive, its gate (compose/lake-gate.sh) and its adapter
# (QD_VERIFY_ADMIN_IMAGE, the image this repository builds), on a network
# of the machine's own; the gate also on the lab's "wan" (as the machine's
# published 443, here its 9000) under the machine's name and admin.<name>.
# ROLE is the gate's QD_LAKE_MOVE_ROLE (source, target, or `-` for none),
# QD_LAKE_MOVE_TARGETS from $MOVE_TARGETS; POOLS is QD_LAKE_POOLS (a pool's
# node, also on the lab's "pool" network for its peers). The gate asks a
# stub that lets every request pass (the core's check is the core's).
REPO=$(cd "$LAB/../../.." && pwd)
machine_up() {
  # The module's scripts, readable by the containers' users (a checkout's
  # umask may keep them from others).
  mkdir -p "$D/compose"
  cp "$REPO"/compose/*.sh "$D/compose/"
  chmod 755 "$D/compose" "$D"/compose/*.sh
  docker network inspect "$P-wan" >/dev/null 2>&1 || {
    docker network create "$P-wan" >/dev/null
    docker network create "$P-pool" >/dev/null
    docker network connect "$P-wan" "$P-ctl"
    docker run -d --name "$P-stub" --network "$P-wan" --network-alias stub nginx:alpine \
      sh -c 'printf "events{}\nhttp{server{listen 8080;location /{return 200;}}}\n" >/tmp/n.conf; exec nginx -c /tmp/n.conf -g "daemon off;"' >/dev/null
  }
}
machine() {
  local n=$1 role=$2 pools=${3:-} q="$D/qd-$1" extra=()
  machine_up
  mkdir -p "$q"
  cp "$D/ca.crt" "$q/ca.crt"
  cat "$D/tls-$n/rustfs_cert.pem" "$D/tls-$n/rustfs_key.pem" >"$q/machine.pem"
  # The node agent's revoked list, empty (the gate's backups path refuses
  # every client without it).
  printf '# revoked serials\n' >"$q/revoked-serials"
  chmod -R a+rX "$q"
  docker network create "$P-n-$n" >/dev/null 2>&1
  docker rm -f "$P-$n" "$P-$n-gate" "$P-$n-admin" >/dev/null 2>&1
  # The pools as the node agent hands them: its file lake/pools, which a
  # running node does not read again (RustFS takes a new list live).
  mkdir -p "$q/lake"
  printf '%s\n' "$pools" >"$q/lake/pools"
  chmod -R a+rX "$q/lake"
  [ -n "$pools" ] && extra=(--add-host "$n:127.0.0.1" -e QD_LAKE_PEER_BIND=0.0.0.0)
  docker run -d --name "$P-$n" --hostname "$n" --network "$P-n-$n" --network-alias rustfs \
    --memory "${QD_VERIFY_NODE_MEMORY:-700m}" --init --env-file "$D/root.env" -e LAKE_DRIVES=1 \
    -e "QD_MACHINE_NAME=$n" -e RUSTFS_UNSAFE_BYPASS_DISK_CHECK=true -e RUSTFS_TLS_PATH=/run/rustfs-tls \
    -e RUSTFS_TLS_RELOAD_ENABLE=1 -e RUSTFS_SERVER_MTLS_ENABLE=1 -e QD_RUSTFS_TLS_SOURCE=/run/qd-node \
    -e RUSTFS_OBS_LOGGER_LEVEL=warn -e RUSTFS_OBS_LOG_DIRECTORY= -e RUSTFS_OBS_LOG_STDOUT_ENABLED=true \
    -e RUSTFS_OBS_METRICS_EXPORT_ENABLED=false "${extra[@]}" \
    --tmpfs /run/rustfs-tls:uid=10001,gid=10001,mode=0700 \
    -e RUSTFS_CONFIG_FILE=/run/rustfs-cfg/rustfs.env --tmpfs /run/rustfs-cfg:uid=10001,gid=10001,mode=0700 \
    -v "$q/lake:/etc/qd/lake:ro" \
    -v "$P-d-$n:/data/1" -v "$D/compose/rustfs-drives.sh:/etc/qd/rustfs/drives.sh:ro" \
    -v "$D/compose/rustfs-tls.sh:/etc/qd/rustfs/tls.sh:ro" -v "$q:/run/qd-node:ro" \
    --entrypoint /etc/qd/rustfs/drives.sh "$IMAGE" server --address :9000 >/dev/null
  [ -n "$pools" ] && docker network connect --alias "$n" "$P-pool" "$P-$n"
  local wan=(--alias "$n" --alias "admin.$n")
  for a in ${WAN_ALIASES:-}; do wan+=(--alias "$a"); done
  docker run -d --name "$P-$n-gate" --network "$P-n-$n" --network-alias "$n" \
    --network-alias qd-move-source --network-alias qd-move-target --network-alias gate \
    --init --user 10001:10001 -e "QD_MACHINE_NAME=$n" -e QD_LAKE_CHECK_URL=http://stub:8080/check \
    -e QD_GATE_CHECK_EVERY=1000 -e QD_GATE_READ_TIMEOUT=0s -e QD_GATE_PEER_PORT=9000 \
    -e "QD_LAKE_MOVE_ROLE=${role#-}" -e "QD_LAKE_MOVE_TARGETS=${MOVE_TARGETS:-}" \
    --tmpfs /run/qd-gate:uid=10001,gid=10001,mode=0700 -v "$q:/run/qd-node:ro" \
    -v "$D/compose/lake-gate.sh:/etc/qd/gate/entrypoint.sh:ro" \
    --entrypoint /etc/qd/gate/entrypoint.sh "${GATE_IMAGE:-traefik:v3.7.13}" >/dev/null
  docker network connect "${wan[@]}" "$P-wan" "$P-$n-gate"
  docker run -d --name "$P-$n-admin" --network "$P-n-$n" --read-only --user 10001:10001 \
    -e QD_LAKE_ADMIN_ADDR=0.0.0.0:9020 -e QD_LAKE_ADMIN_CHECK_ADDR=0.0.0.0:9021 \
    -e QD_LAKE_ADMIN_TLS_DIR=/run/qd-node -e "QD_MACHINE_NAME=$n" --env-file "$D/root.env" \
    -e RUST_LOG=info -v "$q:/run/qd-node:ro" --network-alias admin \
    "${QD_VERIFY_ADMIN_IMAGE:-lake-rustfs-admin:lab}" >/dev/null
}
# adapter NAME METHOD PATH [JSON]: a call to NAME's adapter as the core makes
# it (through its gate, by SNI admin.NAME, the core's certificate).
adapter() { docker exec -i "$P-ctl" python3 /w/lab.py adapter "$@"; }
