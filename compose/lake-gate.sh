#!/bin/sh
# The lake's gate (decision 0066, point 10): the entrypoint of the service
# `gate` in infra/rustfs/gate.yml, a Traefik in front of RustFS run as the
# node agent's user (uid 10001).
#
# It writes the gate's one dynamic file, in a tmpfs, from the environment:
#   - TLS with the lake node's machine certificate (the agent's
#     `machine.pem`, the certificate then the key, read as both), and a
#     client certificate of the installation's CA (`ca.crt`) required of
#     everyone;
#   - before each request, forwardAuth to QD_LAKE_CHECK_URL (the API's
#     /api/internal/machines/lake/check on the application's entry point
#     of the gates), presenting the same machine certificate, with the
#     machine at the door named in X-Forwarded-Tls-Client-Cert-Info
#     (subject and serial), which Traefik writes over whatever came, and
#     its people client (the console's, QD_GATE_PEOPLE_CLIENT) in
#     X-Qd-People-Client, written over whatever came too: a request with the
#     console's credentials (a session token made from a person's sign-in)
#     passes only while that person is signed in to the core and holds
#     what it carries;
#   - one exception, by host name (SNI): `admin.<QD_MACHINE_NAME>` is
#     passed through as TCP, never terminated, to the lake admin adapter
#     (QD_GATE_ADMIN_UPSTREAM), which does its own mTLS with the caller's
#     certificate and checks its role (decision 0091, rulings 71 and 72);
#     the machine's certificate carries that name;
#   - then RustFS, over TLS verified against the CA under the node's name
#     (QD_MACHINE_NAME, its certificate's), presenting the same machine
#     certificate, which a pool node's RustFS requires of every client
#     (tools/verify/rustfs_pool_nodes.sh) and the others do not ask: its S3
#     and admin API on port 9000 (QD_GATE_UPSTREAM), and its console, which RustFS 1.0.5 serves only on its own port
#     (9001), for the paths under /rustfs/console. The console is reached
#     as everything else: with a machine's certificate, the application
#     VM's, whose Traefik people's browsers go through.
#   - on its own entry point `otlp` (4318, not published), RustFS's OTLP
#     metrics push (POST /v1/metrics) over TLS with the machine's
#     certificate and no client certificate asked (RustFS presents none),
#     passed to the machine's OTLP receiver at host.docker.internal:4318
#     (QD_GATE_OTLP_UPSTREAM: the observability module's Alloy, on the
#     host's address on Docker's bridge), over TLS verified under the
#     machine's name, presenting the machine's certificate, which that
#     receiver requires. With no receiver there, the push fails and nothing
#     else does.
# Traefik reads a certificate's file when it reads the configuration that
# names it and watches that file alone, so when the agent renews
# `machine.pem` (looked at every QD_GATE_CHECK_EVERY seconds) the file is
# written again and Traefik takes the certificate without a restart.
#
# The watcher is detached (a child of the container's init, `init: true`).
set -eu
SRC=${QD_GATE_SOURCE:-/run/qd-node}
DYN=${QD_GATE_DYNAMIC:-/run/qd-gate}
EVERY=${QD_GATE_CHECK_EVERY:-30}
WAIT=${QD_GATE_WAIT:-300}
: "${QD_LAKE_CHECK_URL:?set QD_LAKE_CHECK_URL to the API's lake check on the gates' entry point}"
: "${QD_MACHINE_NAME:?set QD_MACHINE_NAME to the lake node's name, its certificate's}"
UPSTREAM=${QD_GATE_UPSTREAM:-https://rustfs:9000}
ADMIN=${QD_GATE_ADMIN_UPSTREAM:-admin:9020}
CONSOLE=${QD_GATE_CONSOLE_UPSTREAM:-https://rustfs:9001}
OTLP=${QD_GATE_OTLP_UPSTREAM:-https://host.docker.internal:4318}
PEOPLE=${QD_GATE_PEOPLE_CLIENT:-lake-rustfs}

log() { echo "lake-gate: $*" >&2; }
present() { [ -s "$SRC/ca.crt" ] && [ -s "$SRC/machine.pem" ]; }
# What the agent's files are now. Never printed.
fingerprint() { cat "$SRC/ca.crt" "$SRC/machine.pem" 2>/dev/null | sha256sum | cut -d' ' -f1; }

# The dynamic file, aside then renamed.
write() {
  cat >"$DYN/.gate.yml.new" <<YML
tcp:
  routers:
    admin:
      entryPoints: [lake]
      rule: "HostSNI(\`admin.$QD_MACHINE_NAME\`)"
      tls:
        passthrough: true
      service: admin
  services:
    admin:
      loadBalancer:
        servers:
          - address: "$ADMIN"
http:
  routers:
    lake:
      entryPoints: [lake]
      rule: "PathPrefix(\`/\`)"
      tls: {}
      middlewares: [machine, people, ask]
      service: rustfs
    # Trino's Iceberg client asks for a view of every table's name before
    # loading it: a 404 there is its expected answer (sdk decision 0027,
    # point 5). The same way in, without access log.
    views:
      entryPoints: [lake]
      rule: "(Method(\`GET\`) || Method(\`HEAD\`)) && PathRegexp(\`^/iceberg/v1/[^/]+/namespaces/[^/]+/views/[^/]+\$\`)"
      tls: {}
      middlewares: [machine, people, ask]
      service: rustfs
      observability:
        accessLogs: false
    console:
      entryPoints: [lake]
      rule: "PathPrefix(\`/rustfs/console\`)"
      tls: {}
      middlewares: [machine, people, ask]
      service: console
    otlp:
      entryPoints: [otlp]
      # The Host rule picks the TLS options "otlp" for that name: by SNI.
      rule: "Host(\`$QD_MACHINE_NAME\`) && Method(\`POST\`) && Path(\`/v1/metrics\`)"
      tls:
        options: otlp
      service: otlp
  middlewares:
    machine:
      passTLSClientCert:
        info:
          serialNumber: true
          subject:
            organization: true
            organizationalUnit: true
            commonName: true
    people:
      headers:
        customRequestHeaders:
          X-Qd-People-Client: "$PEOPLE"
    ask:
      forwardAuth:
        address: "$QD_LAKE_CHECK_URL"
        tls:
          ca: $SRC/ca.crt
          cert: $SRC/machine.pem
          key: $SRC/machine.pem
  services:
    rustfs:
      loadBalancer:
        serversTransport: rustfs
        servers:
          - url: "$UPSTREAM"
    console:
      loadBalancer:
        serversTransport: rustfs
        servers:
          - url: "$CONSOLE"
    otlp:
      loadBalancer:
        serversTransport: rustfs
        servers:
          - url: "$OTLP"
  serversTransports:
    rustfs:
      serverName: "$QD_MACHINE_NAME"
      rootCAs: [$SRC/ca.crt]
      certificates:
        - certFile: $SRC/machine.pem
          keyFile: $SRC/machine.pem
tls:
  options:
    default:
      minVersion: VersionTLS12
      clientAuth:
        caFiles: [$SRC/ca.crt]
        clientAuthType: RequireAndVerifyClientCert
    otlp:
      minVersion: VersionTLS12
  stores:
    default:
      defaultCertificate:
        certFile: $SRC/machine.pem
        keyFile: $SRC/machine.pem
YML
  mv -f "$DYN/.gate.yml.new" "$DYN/gate.yml"
}

watch() {
  current=$1
  while sleep "$EVERY"; do
    present || continue
    now=$(fingerprint)
    [ "$now" = "$current" ] && continue
    write
    current=$now
    log "the renewed certificate is read again"
  done
}

waited=0
until present; do
  if [ "$waited" -ge "$WAIT" ]; then
    log "no ca.crt and machine.pem in $SRC after ${WAIT}s: is the node agent running?"
    exit 1
  fi
  [ "$waited" = 0 ] && log "waiting for the node agent's files in $SRC"
  sleep 2
  waited=$((waited + 2))
done
mkdir -p "$DYN"
write
(watch "$(fingerprint)" &)

exec traefik --providers.file.directory="$DYN" --providers.file.watch=true \
  --entrypoints.lake.address=:9000 \
  --entrypoints.lake.transport.respondingTimeouts.readTimeout="${QD_GATE_READ_TIMEOUT:-0s}" \
  --entrypoints.otlp.address=:4318 \
  --log.level="${QD_GATE_LOG_LEVEL:-ERROR}" --log.format=json \
  --accesslog=true --accesslog.format=json \
  --accesslog.filters.statuscodes=400-599 --accesslog.filters.retryattempts=true "$@"
