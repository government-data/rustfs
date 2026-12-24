#!/bin/bash
# A lake of pools grows, evens out and shrinks (core decision 0110, amended
# for RustFS 1.1.0), every pool four machines of one drive each (EC:2),
# clients through a gate that sends requests only to nodes whose
# /health/ready answers 200 and passes a failed request to another (as the
# lake proxies do), a probe writing and reading through it the whole time.
#
# RustFS 1.1.0 refuses to start a node whose pool list differs from its
# peers' (but for a strict prefix while they serve), so the pools change by
# its pool maintenance and hot reload, never by restarting the old nodes
# with another list:
#
#   (a) the first pool p (lake-p1 … lake-p4), objects and tables in it;
#   (b) a second pool q joins: maintenance `expand` entered on lake-p1;
#       q's nodes start with both pools and wait in standby (the gate does
#       not send them anything: /health/ready 503); preflight until ready;
#       maintenance left with apply and the two pools' list ("direct
#       submit": RustFS writes every node's RUSTFS_CONFIG_FILE and switches
#       every node in place, the waiting ones activated); the gate then on
#       all eight. No node restarted;
#   (c) a rebalance, as the adapter's src/rebalance.rs asks it;
#   (d) the first pool decommissioned while the probe runs, to complete;
#       maintenance `decommission` and its exit with q's list alone: the
#       nodes left switch in place; p's nodes stopped after; the tables'
#       catalog checked (RustFS 1.0.7 left it on the pool that left; the
#       core's handover settles it again when needed);
#   (e) q's nodes restarted one at a time (the list each starts with is the
#       one its config file now says): rolling restarts after the reloads;
#   (f) a node of q started with a list its peers do not have (p and q,
#       p's nodes gone): it never serves (RustFS's drift check refuses it,
#       or it waits for the peers of its list), its peers untouched.
#
# The probe's errors and its longest gap are said for each step. Throwaway
# containers, networks and volumes only (qs-verify-expand-…), random root
# keys never printed, synthetic objects. Run alone, from the repository
# root:   bash tools/verify/rustfs_expand.sh
# Needs docker and openssl.
set -u
export LC_ALL=C
IMAGE=${RUSTFS_IMAGE:-docker.io/rustfs/rustfs:1.1.0@sha256:2b7ab5b97481d4670de29826b09999ec809ad94e1825cec39642023477742620}
P=qs-verify-expand
N=${QD_VERIFY_OBJECTS:-120}
export QD_VERIFY_NODE_MEMORY=${QD_VERIFY_NODE_MEMORY:-600m}
export GATE_HEALTH=/health/ready
# shellcheck source=tools/verify/lab/lab.sh
. "$(dirname "$0")/lab/lab.sh"
trap lab_cleanup EXIT
lab_up
PN="lake-p1 lake-p2 lake-p3 lake-p4"
QN="lake-q1 lake-q2 lake-q3 lake-q4"
for n in $PN $QN; do cert "$n" qd-lake; done
# shellcheck disable=SC2086
drive $PN $QN
ONE="https://lake-p{1...4}:9000/data/1"
QQ="https://lake-q{1...4}:9000/data/1"
TWO="$ONE $QQ"
probe_start() { # NAME
  docker exec -d "$P-ctl" python3 /w/lab.py probe gw 1800 "/tmp/probe-$1"
}
probe_end() { # NAME: errors and the longest gap
  docker exec "$P-ctl" touch /tmp/probe-stop
  until docker exec "$P-ctl" test -e "/tmp/probe-$1.done"; do sleep 1; done
  docker exec "$P-ctl" rm -f /tmp/probe-stop
  py psum "/tmp/probe-$1"
}
clean() { # SUMMARY: no error
  case "$1" in *'"errors": 0'*) return 0 ;; *) return 1 ;; esac
}
ms() { date +%s%3N; }
cfg() { docker exec "$P-$1" cat /run/rustfs-cfg/rustfs.env 2>/dev/null; }
pid1() { docker inspect -f '{{.State.StartedAt}}' "$P-$1"; }

echo "== (a) the first pool: four machines, one drive each"
# shellcheck disable=SC2086
for n in $PN; do node "$n" "$ONE"; done
r=$(ready lake-p1 180)
[ "$r" != "not ready" ] || { ko "(a) the first pool starts"; logtail lake-p1; exit 1; }
# shellcheck disable=SC2086
gate gw $PN
py setup http://gw:9000 >/dev/null && py put http://gw:9000 qd-lake objs "$N" 262144 >/dev/null &&
  ok "(a) $N objects of 256 KiB through the gate" || ko "(a) objects"
py tables lake-p1 bronze 4 >/dev/null && for t in 0 1 2 3; do py commit lake-p1 bronze "t$t" round 1 >/dev/null; done &&
  ok "(a) 4 Iceberg tables, a commit each" || ko "(a) tables"
note "(a) maintenance status: $(py field lake-p1 GET /rustfs/admin/v3/pools/maintenance/status '' active activePoolCount topologyGeneration)"

echo "== (b) a second pool, by maintenance and hot reload"
before=""
for n in $PN; do before="$before $(pid1 "$n")"; done
probe_start b
t0=$(ms)
a=$(py field lake-p1 POST /rustfs/admin/v3/pools/maintenance/enter '{"mode":"expand","reason":"qs verify: pool q"}' active mode)
case "$a" in 200*'"active": true'*) ok "(b) maintenance expand entered: $a" ;; *) ko "(b) enter: $a" ;; esac
# shellcheck disable=SC2086
for n in $QN; do node "$n" "$TWO"; done
VOLS="[\"$ONE\",\"$QQ\"]"
for i in $(seq 1 90); do
  pf=$(py field lake-p1 POST /rustfs/admin/v3/pools/preflight "{\"mode\":\"expand\",\"volumes\":$VOLS}" ready readyForHotReload)
  case "$pf" in *'"ready": true'*) break ;; esac
  sleep 2
done
t1=$(ms)
case "$pf" in *'"ready": true'*) ok "(b) preflight ready after $(((t1 - t0) / 1000)) s: $pf" ;;
*)
  ko "(b) preflight: $pf"
  py field lake-p1 POST /rustfs/admin/v3/pools/preflight "{\"mode\":\"expand\",\"volumes\":$VOLS}" | cut -c1-1500
  logtail lake-q1 10
  ;;
esac
a=$(py field lake-p1 POST /rustfs/admin/v3/pools/maintenance/exit "{\"apply\":true,\"mode\":\"expand\",\"volumes\":$VOLS}" reloaded maintenanceExited zeroDowntime previousPoolCount newPoolCount)
t2=$(ms)
case "$a" in 200*'"reloaded": true'*'"maintenanceExited": true'*) ok "(b) hot reload in $((t2 - t1)) ms: $a" ;;
*)
  ko "(b) exit: $a"
  py field lake-p1 POST /rustfs/admin/v3/pools/maintenance/exit "{\"apply\":true,\"mode\":\"expand\",\"volumes\":$VOLS}" | cut -c1-1500
  ;;
esac
r=$(ready lake-q1 120)
[ "$r" != "not ready" ] && ok "(b) the second pool's nodes serve ($r after the reload)" || { ko "(b) q serves"; logtail lake-q1 10; }
# shellcheck disable=SC2086
gate gw $PN $QN
sleep 6
s=$(probe_end b)
clean "$s" && ok "(b) no error through the gate while it grew: $s" || ko "(b) probe: $s"
after=""
for n in $PN; do after="$after $(pid1 "$n")"; done
[ "$before" = "$after" ] && ok "(b) no old node restarted" || ko "(b) an old node restarted"
c1=$(cfg lake-p2)
case "$c1" in *lake-q*) ok "(b) RustFS rewrote lake-p2's config file: $c1" ;; *) ko "(b) lake-p2's config file: $c1" ;; esac
u=$(py usage lake-q2)
case "$u" in *lake-q*) ok "(b) two pools: $u" ;; *) ko "(b) pools: $u" ;; esac
c=$(py check http://gw:9000 qd-lake objs)
[ "$c" = "$N/$N" ] && ok "(b) objects intact ($c)" || ko "(b) objects: $c"
py commit lake-q1 bronze t1 round 2 >/dev/null && ok "(b) a table takes a commit through a new node" || ko "(b) commit through q"

echo "== (c) a rebalance"
probe_start c
a=$(py admin lake-p1 POST /rustfs/admin/v3/rebalance/start)
case "$a" in 200*) ok "(c) started" ;; *) ko "(c) start: ${a:0:200}" ;; esac
for i in $(seq 1 90); do
  st=$(py admin lake-p1 GET /rustfs/admin/v3/rebalance/status)
  case "$st" in *'"Started"'*) sleep 2 ;; *) break ;; esac
done
case "$st" in *'"Completed"'*) ok "(c) completed" ;; *) ko "(c) not completed: ${st:0:300}" ;; esac
note "(c) pools after: $(py usage lake-q2)"
s=$(probe_end c)
clean "$s" && ok "(c) no error through the gate while it moved: $s" || ko "(c) probe: $s"
c=$(py check http://gw:9000 qd-lake objs)
[ "$c" = "$N/$N" ] && ok "(c) objects intact ($c)" || ko "(c) objects: $c"

echo "== (d) the first pool decommissioned and taken out by hot reload"
t=$(py snapshot lake-q1 /tmp/snap.json)
[ "$t" = 4 ] && ok "(d) the tables' current metadata and the rules kept before ($t tables)" || ko "(d) snapshot: $t"
probe_start d
a=$(py admin lake-p1 POST "/rustfs/admin/v3/pools/decommission?pool=0&by-id=true")
case "$a" in 200*) ok "(d) decommission started" ;; *) ko "(d) start: ${a:0:200}" ;; esac
for i in $(seq 1 150); do
  st=$(py admin lake-p1 GET "/rustfs/admin/v3/pools/status?pool=0&by-id=true")
  case "$st" in *'"complete":true'*) break ;; *'"failed":true'*) break ;; esac
  sleep 2
done
case "$st" in *'"complete":true'*) ok "(d) complete" ;; *) ko "(d) not complete: ${st:0:300}" ;; esac
# shellcheck disable=SC2086
gate gw $QN
sleep 5
c=$(py check http://gw:9000 qd-lake objs)
[ "$c" = "$N/$N" ] && ok "(d) objects intact on the second pool's nodes ($c)" || ko "(d) objects before the reload: $c"
t1=$(ms)
a=$(py field lake-q1 POST /rustfs/admin/v3/pools/maintenance/enter '{"mode":"decommission","reason":"qs verify: pool p out"}' active mode)
case "$a" in 200*'"active": true'*) ok "(d) maintenance decommission entered on lake-q1: $a" ;; *) ko "(d) enter: $a" ;; esac
VOLS="[\"$QQ\"]"
pf=$(py field lake-q1 POST /rustfs/admin/v3/pools/preflight "{\"mode\":\"decommission\",\"volumes\":$VOLS}" ready readyForHotReload)
case "$pf" in *'"ready": true'*) ok "(d) preflight: $pf" ;; *)
  ko "(d) preflight: $pf"
  py field lake-q1 POST /rustfs/admin/v3/pools/preflight "{\"mode\":\"decommission\",\"volumes\":$VOLS}" | cut -c1-1500
  ;;
esac
a=$(py field lake-q1 POST /rustfs/admin/v3/pools/maintenance/exit "{\"apply\":true,\"mode\":\"decommission\",\"volumes\":$VOLS}" reloaded maintenanceExited zeroDowntime previousPoolCount newPoolCount)
t2=$(ms)
case "$a" in 200*'"reloaded": true'*'"maintenanceExited": true'*) ok "(d) hot reload out in $((t2 - t1)) ms: $a" ;;
*)
  ko "(d) exit: $a"
  py field lake-q1 POST /rustfs/admin/v3/pools/maintenance/exit "{\"apply\":true,\"mode\":\"decommission\",\"volumes\":$VOLS}" | cut -c1-1500
  ;;
esac
sleep 3
# shellcheck disable=SC2086
stop $PN
sleep 5
s=$(probe_end d)
clean "$s" && ok "(d) no error through the gate while it emptied and left: $s" || ko "(d) probe: $s"
u=$(py usage lake-q2)
case "$u" in *lake-p*) ko "(d) pools: $u" ;; *lake-q*) ok "(d) one pool left: $u" ;; *) ko "(d) pools: $u" ;; esac
c=$(py check http://gw:9000 qd-lake objs 2>/dev/null)
note "(d) objects after p left, before any catalog step: $c"
tl=$(py locations lake-q1 bronze 2>&1 | head -c 300)
note "(d) the catalog after p left: $tl"
case "$c" in "$N/$N") ok "(d) objects intact with p gone ($c)" ;; *)
  a=$(py resettle lake-q1 /tmp/snap.json | tail -1)
  case "$a" in *'"tables": "4/4"'*'"rules_equal": true'*) ok "(d) catalog made again (handover): $a" ;; *) ko "(d) resettle: $a" ;; esac
  c=$(py check http://gw:9000 qd-lake objs)
  [ "$c" = "$N/$N" ] && ok "(d) objects intact after the handover ($c)" || ko "(d) objects: $c"
  ;;
esac
py commit lake-q1 bronze t0 round 3 >/dev/null && ok "(d) a table takes a commit after" || ko "(d) commit after"
c1=$(cfg lake-q3)
case "$c1" in *lake-p*) ko "(d) lake-q3's config file still names p: $c1" ;; *lake-q*) ok "(d) lake-q3's config file: $c1" ;; *) ko "(d) config: $c1" ;; esac

echo "== (e) q's nodes restarted one at a time with the list RustFS wrote"
probe_start e
for n in $QN; do
  v=$(cfg "$n" | sed -n 's/^RUSTFS_VOLUMES="\(.*\)".*/\1/p')
  node "$n" "$v"
  r=$(ready "$n" 180)
  [ "$r" != "not ready" ] || { ko "(e) $n back"; logtail "$n" 10; }
  sleep 8
done
s=$(probe_end e)
clean "$s" && ok "(e) rolling restarts, no error through the gate: $s" || ko "(e) probe: $s"
c=$(py check http://gw:9000 qd-lake objs)
[ "$c" = "$N/$N" ] && ok "(e) objects intact ($c)" || ko "(e) objects: $c"

echo "== (f) a node started with a list its peers do not have"
probe_start f
node lake-q4 "$TWO"
l=""
for i in $(seq 1 45); do
  l=$(docker logs "$P-lake-q4" 2>&1 | grep -io 'configuration drift[^"]*' | head -1 | cut -c1-200)
  [ -n "$l" ] && break
  sleep 2
done
st=$(docker inspect -f '{{.State.Status}} {{.State.ExitCode}} restarts={{.RestartCount}}' "$P-lake-q4")
rd=$(docker exec "$P-ctl" python3 -c 'import requests;print(requests.get("https://lake-q4:9000/health/ready",verify="/d/ca.crt",cert=("/d/tls-cli/client_cert.pem","/d/tls-cli/client_key.pem"),timeout=3).status_code)' 2>/dev/null || echo down)
case "$l:$rd" in
*rift*) ok "(f) refused ($st, ready: $rd): $l" ;;
*:200) ko "(f) it serves with a list its peers do not have: $st" ;;
*)
  ok "(f) it does not serve ($st, ready: $rd)"
  docker logs "$P-lake-q4" 2>&1 | grep -iv 'initializing\|starting' | tail -3 | cut -c1-200 | sed 's/^/         /'
  ;;
esac
node lake-q4 "$QQ"
r=$(ready lake-q4 180)
[ "$r" != "not ready" ] && ok "(f) back with the right list ($r)" || ko "(f) back"
sleep 6
s=$(probe_end f)
clean "$s" && ok "(f) its peers served throughout: $s" || ko "(f) probe: $s"
n=$(py new http://gw:9000)
note "the probe's new objects read back: $n"

[ "$FAILED" = 0 ] && echo "ALL OK" || echo "SOME FAILED"
exit "$FAILED"
