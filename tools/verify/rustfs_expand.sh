#!/bin/bash
# A lake of pools grows, evens out and shrinks (core decision 0110), with
# RustFS 1.0.7, every pool four machines of one drive each (EC:2), clients
# through a gate that health-checks the nodes and passes a failed request
# to another (as the lake proxies do), a probe writing and reading through
# it the whole time:
#
#   (a) the first pool p (lake-p1 … lake-p4), objects in it;
#   (b) a second pool q joins "gate first": its nodes start with the list
#       of both pools, the gate sends every request to them alone, the
#       first pool's nodes are recreated one at a time with the new list,
#       then the gate serves all eight: never a node serving with a list
#       the others do not have;
#   (c) a rebalance (RustFS's admin rebalance/start, as the adapter's
#       src/rebalance.rs asks it): objects move from the full pool to the
#       empty one; its status read as the adapter reads it; a second start
#       while one runs refused; stopped and started again;
#   (d) the first pool decommissioned while the probe runs, to complete;
#       the tables' current metadata and the buckets' rules kept; the nodes
#       started again with the second pool alone; RustFS 1.0.7 keeps a table
#       bucket's catalog in a hidden prefix that the decommission does not
#       move, so every object of the bucket is refused until the catalog is
#       made again (table bucket enabled, each table registered at its
#       kept metadata, the rules compared), as the core does after a pool
#       leaves: every object and table intact.
#
# The probe's errors and its longest gap are said for each step. Throwaway
# containers, networks and volumes only (qs-verify-expand-…), random root
# keys never printed, synthetic objects. Run alone, from the repository
# root:   bash tools/verify/rustfs_expand.sh
# Needs docker and openssl.
set -u
export LC_ALL=C
IMAGE=${RUSTFS_IMAGE:-docker.io/rustfs/rustfs:1.0.7@sha256:69bd3c4d8d79b74723bfd68c9fbd9085155d4d4b44a5a136d87502f3075cc68c}
P=qs-verify-expand
N=${QD_VERIFY_OBJECTS:-120}
export QD_VERIFY_NODE_MEMORY=${QD_VERIFY_NODE_MEMORY:-450m}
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
TWO="$ONE https://lake-q{1...4}:9000/data/1"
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

echo "== (b) a second pool, gate first"
probe_start b
# shellcheck disable=SC2086
for n in $QN; do node "$n" "$TWO"; done
r=$(ready lake-q1 180)
[ "$r" != "not ready" ] && ok "(b) the second pool's nodes serve with both pools ($r)" ||
  { ko "(b) the second pool starts"; logtail lake-q1 10; }
# shellcheck disable=SC2086
gate gw $QN
sleep 5
for n in $PN; do
  node "$n" "$TWO"
  r=$(ready "$n" 180)
  [ "$r" != "not ready" ] || { ko "(b) $n back with both pools"; logtail "$n" 10; }
done
# shellcheck disable=SC2086
gate gw $PN $QN
sleep 5
s=$(probe_end b)
clean "$s" && ok "(b) no error through the gate while it grew: $s" || ko "(b) probe: $s"
u=$(py usage lake-q2)
case "$u" in *lake-q*) ok "(b) two pools: $u" ;; *) ko "(b) pools: $u" ;; esac
c=$(py check http://gw:9000 qd-lake objs)
[ "$c" = "$N/$N" ] && ok "(b) objects intact ($c)" || ko "(b) objects: $c"

echo "== (c) a rebalance"
probe_start c
a=$(py admin lake-p1 POST /rustfs/admin/v3/rebalance/start)
case "$a" in 200*) ok "(c) started" ;; *) ko "(c) start: ${a:0:200}" ;; esac
a=$(py admin lake-p1 POST /rustfs/admin/v3/rebalance/start)
case "$a" in 200*) ko "(c) a second start while one runs was taken" ;; *) ok "(c) a second start refused: ${a:0:120}" ;; esac
for i in $(seq 1 90); do
  st=$(py admin lake-p1 GET /rustfs/admin/v3/rebalance/status)
  case "$st" in *'"Started"'*) sleep 2 ;; *) break ;; esac
done
note "(c) status: ${st:0:400}"
case "$st" in *'"Completed"'*) ok "(c) completed" ;; *) ko "(c) not completed" ;; esac
note "(c) pools after: $(py usage lake-q2)"
s=$(probe_end c)
clean "$s" && ok "(c) no error through the gate while it moved: $s" || ko "(c) probe: $s"
c=$(py check http://gw:9000 qd-lake objs)
[ "$c" = "$N/$N" ] && ok "(c) objects intact ($c)" || ko "(c) objects: $c"
a=$(py admin lake-p1 POST /rustfs/admin/v3/rebalance/stop)
note "(c) stop once completed: ${a:0:120}"

echo "== (d) the first pool decommissioned"
probe_start d
a=$(py admin lake-p1 POST "/rustfs/admin/v3/pools/decommission?pool=0&by-id=true")
case "$a" in 200*) ok "(d) decommission started" ;; *) ko "(d) start: ${a:0:200}" ;; esac
for i in $(seq 1 120); do
  st=$(py admin lake-p1 GET "/rustfs/admin/v3/pools/status?pool=0&by-id=true")
  case "$st" in *'"complete":true'*) break ;; *'"failed":true'*) break ;; esac
  sleep 2
done
case "$st" in *'"complete":true'*) ok "(d) complete" ;; *) ko "(d) not complete: ${st:0:300}" ;; esac
s=$(probe_end d)
clean "$s" && ok "(d) no error through the gate while it emptied: $s" || ko "(d) probe: $s"
# shellcheck disable=SC2086
gate gw $QN
sleep 5
c=$(py check http://gw:9000 qd-lake objs)
[ "$c" = "$N/$N" ] && ok "(d) objects intact on the second pool's nodes ($c)" || ko "(d) objects before the restart: $c"
# RustFS keeps the table buckets' catalog in a hidden prefix that a
# decommission does not move: what the core keeps before the pool leaves.
t=$(py snapshot lake-q1 /tmp/snap.json)
[ "$t" = 4 ] && ok "(d) the tables' current metadata and the rules kept ($t tables)" || ko "(d) snapshot: $t"
# The second pool alone: its nodes recreated with its list, the gate on them.
for n in $QN; do node "$n" "https://lake-q{1...4}:9000/data/1"; done
# shellcheck disable=SC2086
stop $PN
r=$(ready lake-q1 180)
[ "$r" != "not ready" ] && ok "(d) the second pool serves alone ($r)" || { ko "(d) alone"; logtail lake-q1 10; }
c=$(py check http://gw:9000 qd-lake objs 2>/dev/null)
note "(d) objects before the catalog is made again: $c (RustFS 1.0.7: the table bucket's catalog stayed on the pool that left)"
a=$(py resettle lake-q1 /tmp/snap.json | tail -1)
case "$a" in *'"tables": "4/4"'*'"rules_equal": true'*) ok "(d) catalog made again: $a" ;; *) ko "(d) resettle: $a" ;; esac
py commit lake-q1 bronze t0 round 2 >/dev/null && ok "(d) a table takes a commit after" || ko "(d) commit after"
for i in 1 2 3 4 5 6; do
  c=$(py check http://gw:9000 qd-lake objs)
  [ "$c" = "$N/$N" ] && break
  sleep 5
done
[ "$c" = "$N/$N" ] && ok "(d) objects intact on the second pool alone ($c)" || ko "(d) objects: $c"
n=$(py new http://gw:9000)
note "(d) the probe's new objects read back: $n"

[ "$FAILED" = 0 ] && echo "ALL OK" || echo "SOME FAILED"
exit "$FAILED"
