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
#   - one path without the core's check: the installation's backups bucket
#     (QD_GATE_BACKUPS_BUCKET, qd-store-core-backups; sdk decision 0034),
#     path style under the machine's name, so that a new master reads its
#     copy back while the core is what it restores; a client certificate
#     of the CA, not revoked, and RustFS's signature with that bucket's one
#     user still guard it: before each request, forwardAuth to the
#     adapter's check (QD_GATE_REVOKED_CHECK, http://admin:9021/backups/check
#     on the lake's own network), which answers 200 only when the node
#     agent's list of revoked certificates (revoked-serials beside
#     machine.pem) is there and does not name the certificate at the door
#     (sdk decision 0034, amendment of 2026-12-10): a lost master's (the
#     recovery kit's) stops passing once the restored core revoked it; nor
#     does revoked-before (third amendment), by the certificate's subject
#     and notBefore, which this path's middleware passes too: every
#     certificate of a machine the core signed again that starts earlier
#     (a restored master's, also a renewal the restored core never knew);
#   - one exception, by host name (SNI): `admin.<QD_MACHINE_NAME>` is
#     passed through as TCP, never terminated, to the lake admin adapter
#     (QD_GATE_ADMIN_UPSTREAM), which does its own mTLS with the caller's
#     certificate and checks its role (decision 0091, rulings 71 and 72);
#     the machine's certificate carries that name; and `admin.qd-lake`, the
#     lake's stable name under DRBD (core decision 0109), which follows
#     whichever lake machine holds the lake and which every lake machine's
#     certificate carries;
#   - then RustFS, over TLS verified against the CA under the node's name
#     (QD_MACHINE_NAME, its certificate's), presenting the same machine
#     certificate, which a pool node's RustFS requires of every client
#     (tools/verify/rustfs_pool_nodes.sh) and the others do not ask: its S3
#     and admin API on port 9000 (QD_GATE_UPSTREAM), and its console, which RustFS 1.0.5 serves only on its own port
#     (9001), for the paths under /rustfs/console. The console is reached
#     as everything else: with a machine's certificate, the application
#     VM's, whose Traefik people's browsers go through.
#   - a client's connection is closed after QD_GATE_KEEPALIVE_MAX (5m) of
#     keep-alive, so it connects again with the certificate it holds now:
#     the core's check reads the certificate of the connection, and after a
#     machine's renewal the one before passes only ten minutes (core
#     decision 0066, point 14, amended 2026-12-11); Loki's and Mimir's
#     uploads kept one connection open for hours and were refused;
#   - `GET|HEAD /health`, RustFS's readiness (its /health/ready: 503
#     while a node starts or waits in standby for a pool hot reload), with a client certificate of the CA and no question to
#     the core: the lake proxies' health checks, every few seconds against
#     every node (core decision 0110), so that no request goes to a node
#     that would answer 503;
#   - while the lake moves into pools (core decision 0110), on its own entry
#     point `peer` (9100, plain HTTP on the module's `lake` network alone,
#     where this gate is also `qd-move-source` and `qd-move-target`):
#     RustFS's site replication, whose client presents no certificate, by
#     the site's host name. The side's own name goes to its RustFS; the
#     other side's to that side's gates on 443 (QD_LAKE_MOVE_ROLE `source`:
#     the target's nodes, QD_LAKE_MOVE_TARGETS, each health-checked;
#     `target`: `qd-lake`, the source), presenting the machine's certificate,
#     asked of the core as any request is. Without QD_LAKE_MOVE_ROLE the
#     entry point routes nothing;
#   - on its own entry point `otlp` (4318, not published, on the module's
#     own networks alone), RustFS's OTLP metrics push (POST /v1/metrics) in
#     plain HTTP to `gate`: RustFS resolves the machine's name to its own
#     loopback (a pool's node must), so it cannot reach the gate under it;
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
# A write that fails is logged (WARN, with why) and tried again at the next
# look; only after QD_GATE_FAIL_LIMIT failures in a row does the watcher
# stop the container (TERM to its init), which Docker starts again: the
# gate never keeps presenting a renewed-away certificate in silence. A
# write not done yet, or a watcher gone, makes the container unhealthy
# (`entrypoint.sh health`, its copy in the tmpfs).
#
# Its lines are JSON, as Traefik's (sdk decision 0027): time, level, msg.
# The watcher is detached (a child of the container's init, `init: true`).
set -eu
SRC=${QD_GATE_SOURCE:-/run/qd-node}
DYN=${QD_GATE_DYNAMIC:-/run/qd-gate}

# `entrypoint.sh health`: the dynamic file written for the certificate in
# use and the watcher alive.
if [ "${1:-}" = health ]; then
  [ ! -e "$DYN/stale" ] || exit 1
  [ -s "$DYN/watcher.pid" ] && kill -0 "$(cat "$DYN/watcher.pid")" 2>/dev/null || exit 1
  exit 0
fi
EVERY=${QD_GATE_CHECK_EVERY:-30}
WAIT=${QD_GATE_WAIT:-300}
: "${QD_LAKE_CHECK_URL:?set QD_LAKE_CHECK_URL to the API's lake check on the gates' entry point}"
: "${QD_MACHINE_NAME:?set QD_MACHINE_NAME to the lake node's name, its certificate's}"
UPSTREAM=${QD_GATE_UPSTREAM:-https://rustfs:9000}
ADMIN=${QD_GATE_ADMIN_UPSTREAM:-admin:9020}
CONSOLE=${QD_GATE_CONSOLE_UPSTREAM:-https://rustfs:9001}
OTLP=${QD_GATE_OTLP_UPSTREAM:-https://host.docker.internal:4318}
MOVE_ROLE=${QD_LAKE_MOVE_ROLE:-}
MOVE_TARGETS=${QD_LAKE_MOVE_TARGETS:-}
# The other gates' port: the published RUSTFS_PORT, 443 (a lab's own).
MOVE_PORT=${QD_GATE_PEER_PORT:-443}
PEOPLE=${QD_GATE_PEOPLE_CLIENT:-lake-rustfs}
BACKUPS=${QD_GATE_BACKUPS_BUCKET:-qd-store-core-backups}
REVOKED=${QD_GATE_REVOKED_CHECK:-http://admin:9021/backups/check}
# The console's sign-in start, through the adapter (RustFS 1.1.0 drops the
# state cookie it sets: crates/lake-rustfs-admin/src/oidc_state.rs).
OIDC=${QD_GATE_OIDC_UPSTREAM:-http://admin:9021}
LIMIT=${QD_GATE_FAIL_LIMIT:-10}
STALE=$DYN/stale
PIDFILE=$DYN/watcher.pid
# What the watcher stops: the container's init (tests name another).
STOP=${QD_GATE_STOP_PID:-1}

# One JSON line on stderr: LEVEL MESSAGE (quotes and backslashes made
# plain, line breaks spaces).
log() {
  level=$1
  shift
  msg=$(printf '%s' "$*" | tr '"\\\n\r\t' "''   ")
  printf '{"time":"%s","level":"%s","component":"lake-gate","msg":"%s"}\n' \
    "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$level" "$msg" >&2
}
present() { [ -s "$SRC/ca.crt" ] && [ -s "$SRC/machine.pem" ]; }
# What the agent's files are now. Never printed.
fingerprint() { cat "$SRC/ca.crt" "$SRC/machine.pem" 2>/dev/null | sha256sum | cut -d' ' -f1; }

# The dynamic file, aside then renamed.
# The move's routes on the `peer` entry point: this side's site name to its
# RustFS, the other side's to its gates (core decision 0110).
move_routers() {
  [ -n "$MOVE_ROLE" ] || return 0
  printf '    move-source:\n      entryPoints: [peer]\n      rule: "Host(`qd-move-source`)"\n'
  if [ "$MOVE_ROLE" = source ]; then echo "      service: rustfs"; else echo "      service: move-other"; fi
  printf '    move-target:\n      entryPoints: [peer]\n      rule: "Host(`qd-move-target`)"\n'
  if [ "$MOVE_ROLE" = target ]; then echo "      service: rustfs"; else echo "      service: move-other"; fi
}
move_services() {
  [ -n "$MOVE_ROLE" ] || return 0
  printf '    move-other:\n      loadBalancer:\n        serversTransport: move\n'
  printf '        healthCheck:\n          path: /health\n          interval: 5s\n          timeout: 3s\n        servers:\n'
  if [ "$MOVE_ROLE" = source ]; then
    for t in $MOVE_TARGETS; do printf '          - url: "https://%s:%s"\n' "$t" "$MOVE_PORT"; done
  else
    printf '          - url: "https://qd-lake:%s"\n' "$MOVE_PORT"
  fi
}
move_transport() {
  [ -n "$MOVE_ROLE" ] || return 0
  printf '    move:\n      serverName: qd-lake\n      rootCAs: [%s/ca.crt]\n' "$SRC"
  printf '      certificates:\n        - certFile: %s/machine.pem\n          keyFile: %s/machine.pem\n' "$SRC" "$SRC"
  printf '      forwardingTimeouts:\n        dialTimeout: 5s\n        responseHeaderTimeout: 120s\n'
}

write() {
  case "$MOVE_ROLE" in '' | source | target) ;; *)
    echo "QD_LAKE_MOVE_ROLE is $MOVE_ROLE: source or target"
    return 1
    ;;
  esac
  cat >"$DYN/.gate.yml.new" <<YML || return 1
tcp:
  routers:
    admin:
      entryPoints: [lake]
      rule: "HostSNI(\`admin.$QD_MACHINE_NAME\`) || HostSNI(\`admin.qd-lake\`)"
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
    # The installation's backups (sdk decision 0034): the store bucket of
    # the master's agent, path style under the machine's name or the lake's
    # stable name under DRBD (qd-lake, core decision 0109), with no
    # check by the core, so that a new master reaches its copy while the
    # core it restores is not there (the core's check is what is lost
    # with the master). What still guards it: a client certificate of the
    # installation's CA (the TLS options) that is not revoked (the adapter's
    # check of the node agent's list; no list, no passage) and RustFS's own
    # signature, with the bucket's one user, limited to it (its keys are the
    # agent's and the recovery kit's, rotated after a restore). Only plain
    # segments: no dot or two dots alone, no escape.
    backups:
      entryPoints: [lake]
      rule: "(Host(\`$QD_MACHINE_NAME\`) || Host(\`qd-lake\`)) && PathRegexp(\`^/$BACKUPS(/[.]?[A-Za-z0-9_-][A-Za-z0-9._-]*)*/?\$\`)"
      priority: 100000
      tls: {}
      middlewares: [machine-start, revoked]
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
    health:
      entryPoints: [lake]
      rule: "(Method(\`GET\`) || Method(\`HEAD\`)) && Path(\`/health\`)"
      priority: 100001
      tls: {}
      middlewares: [ready]
      service: rustfs
      observability:
        accessLogs: false
    # The console's sign-in with Government Data on RustFS 1.1.0, whose
    # admin gateway drops every handler's Set-Cookie (rustfs/rustfs#10808,
    # fixed on main by #10670, not released): the authorize request goes,
    # after the same checks, to the adapter, which asks RustFS and adds the
    # browser-binding state cookie RustFS built and lost (only when RustFS's
    # answer has none); the callback clears it as RustFS would. Remove both
    # once the pinned RustFS carries #10670.
    oidc-authorize:
      entryPoints: [lake]
      rule: "Method(\`GET\`) && PathPrefix(\`/rustfs/admin/v3/oidc/authorize/\`)"
      tls: {}
      middlewares: [machine, people, ask]
      service: oidc
    oidc-callback:
      entryPoints: [lake]
      rule: "PathPrefix(\`/rustfs/admin/v3/oidc/callback/\`)"
      tls: {}
      middlewares: [machine, people, ask, oidc-clear]
      service: rustfs
    console:
      entryPoints: [lake]
      rule: "PathPrefix(\`/rustfs/console\`)"
      tls: {}
      middlewares: [machine, people, ask]
      service: console
    otlp:
      entryPoints: [otlp]
      rule: "Method(\`POST\`) && Path(\`/v1/metrics\`)"
      service: otlp
$(move_routers)
  middlewares:
    ready:
      replacePath:
        path: /health/ready
    machine:
      passTLSClientCert:
        info:
          serialNumber: true
          subject:
            organization: true
            organizationalUnit: true
            commonName: true
    # The same with the certificate's notBefore (NB), for the backups
    # path's check: a machine the core signed again (a restored master's)
    # has every certificate that starts earlier revoked (revoked-before).
    machine-start:
      passTLSClientCert:
        info:
          serialNumber: true
          notBefore: true
          subject:
            organization: true
            organizationalUnit: true
            commonName: true
    people:
      headers:
        customRequestHeaders:
          X-Qd-People-Client: "$PEOPLE"
    oidc-clear:
      headers:
        customResponseHeaders:
          Set-Cookie: "rustfs_oidc_state=; Path=/rustfs/admin/v3/oidc/callback/default; Max-Age=0; HttpOnly; SameSite=Lax; Secure"
    revoked:
      forwardAuth:
        address: "$REVOKED"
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
    oidc:
      loadBalancer:
        servers:
          - url: "$OIDC"
    otlp:
      loadBalancer:
        serversTransport: rustfs
        servers:
          - url: "$OTLP"
$(move_services)
  serversTransports:
    rustfs:
      serverName: "$QD_MACHINE_NAME"
      rootCAs: [$SRC/ca.crt]
      certificates:
        - certFile: $SRC/machine.pem
          keyFile: $SRC/machine.pem
$(move_transport)
tls:
  options:
    default:
      minVersion: VersionTLS12
      clientAuth:
        caFiles: [$SRC/ca.crt]
        clientAuthType: RequireAndVerifyClientCert
  stores:
    default:
      defaultCertificate:
        certFile: $SRC/machine.pem
        keyFile: $SRC/machine.pem
YML
  mv -f "$DYN/.gate.yml.new" "$DYN/gate.yml"
}

watch() {
  set +e
  current=$1
  failed=0
  while sleep "$EVERY"; do
    present || continue
    now=$(fingerprint)
    [ "$now" = "$current" ] && continue
    # (`true`, not `:`: a redirection a special builtin cannot make ends the shell.)
    { true >"$STALE"; } 2>/dev/null
    if why=$(write 2>&1); then
      rm -f "$STALE"
      current=$now
      failed=0
      log info "the renewed certificate is read again"
      continue
    fi
    failed=$((failed + 1))
    log warn "the renewed certificate could not be read again (try $failed of $LIMIT): $why"
    if [ "$failed" -ge "$LIMIT" ]; then
      log error "the gate would keep presenting the old certificate: it stops, Docker starts it again"
      kill -TERM "$STOP"
      return
    fi
  done
}

waited=0
until present; do
  if [ "$waited" -ge "$WAIT" ]; then
    log error "no ca.crt and machine.pem in $SRC after ${WAIT}s: is the node agent running?"
    exit 1
  fi
  [ "$waited" = 0 ] && log info "waiting for the node agent's files in $SRC"
  sleep 2
  waited=$((waited + 2))
done
mkdir -p "$DYN"
rm -f "$STALE"
cp "$0" "$DYN/entrypoint.sh"
write
(watch "$(fingerprint)" &
  echo $! >"$PIDFILE")

exec traefik --providers.file.directory="$DYN" --providers.file.watch=true \
  --entrypoints.lake.address=:9000 \
  --entrypoints.lake.transport.respondingTimeouts.readTimeout="${QD_GATE_READ_TIMEOUT:-0s}" \
  --entrypoints.lake.transport.keepAliveMaxTime="${QD_GATE_KEEPALIVE_MAX:-5m}" \
  --entrypoints.otlp.address=:4318 \
  --entrypoints.peer.address=:9100 \
  --entrypoints.peer.transport.respondingTimeouts.readTimeout=0s \
  --log.level="${QD_GATE_LOG_LEVEL:-ERROR}" --log.format=json \
  --accesslog=true --accesslog.format=json \
  --accesslog.filters.statuscodes=400-599 --accesslog.filters.retryattempts=true "$@"
