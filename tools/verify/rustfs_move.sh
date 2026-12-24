#!/bin/bash
# The lake's one-time move from one drive (a DRBD lake's RustFS, "xl-single")
# into a pool of four machines of one drive each, EC:2 (core decision 0110),
# driven as the core drives it, through the adapters (src/lake_move.rs), on
# machines as compose.yml runs them: RustFS with compose/rustfs-drives.sh
# and rustfs-tls.sh, the gate with compose/lake-gate.sh, the adapter's image
# (QD_VERIFY_ADMIN_IMAGE, lake-rustfs-admin:lab: `docker build -t
# lake-rustfs-admin:lab .` first). Every RustFS requires a client
# certificate; machines reach each other only through their gates.
#
#   (a) the source as a lake holds it: `qd-lake` versioned with a 7-day
#       noncurrent expiry, a table bucket with Iceberg tables, the backups
#       store under object lock with `qd-noncurrent`, users and policies;
#   (b) the target, lake-p{1...4} (QD_LAKE_POOLS), a deployment of its own;
#   (c) PUT /move/replication on the source: RustFS's site replication
#       through the gates' `peer` entry points, catalog commits going on;
#       GET /move/inventory of both sides until every bucket is equal;
#   (d) freeze (the writer stops), every table's current metadata on the
#       target (POST /move/present), DELETE /move/replication, POST
#       /move/settle on the target (table bucket, registers, rules);
#   (e) on the target: objects intact, versions, the backups' COMPLIANCE
#       kept (a locked version's delete refused), the users there, the
#       tables at the source's locations take a commit, the rules equal;
#   (f) the target with one machine down still reads and writes;
#   (g) a second pool, lake-q{1...4}, joins live: its machines start with
#       both pools and wait, the adapter's POST /pools/reload (RustFS 1.1.0's
#       pool maintenance and hot reload) takes it in, no running node
#       restarted, writes and reads through both;
#   (h) the first pool leaves: the adapter's decommission to its end, then
#       POST /pools/reload with the second pool alone; objects, tables and a
#       commit on the pool left.
#
# Throwaway containers, networks and volumes only (qs-verify-move-…), random
# root keys never printed, synthetic objects. Run alone, from the repository
# root:   bash tools/verify/rustfs_move.sh
# Needs docker and openssl.
set -u
export LC_ALL=C
IMAGE=${RUSTFS_IMAGE:-docker.io/rustfs/rustfs:1.1.0@sha256:2b7ab5b97481d4670de29826b09999ec809ad94e1825cec39642023477742620}
P=qs-verify-move
N=${QD_VERIFY_OBJECTS:-200}
# shellcheck source=tools/verify/lab/lab.sh
. "$(dirname "$0")/lab/lab.sh"
trap lab_cleanup EXIT
lab_up
cert lake-1 qd-lake admin.lake-1 admin.qd-lake
for n in 1 2 3 4; do cert "lake-p$n" qd-lake "admin.lake-p$n" admin.qd-lake; done
for n in 1 2 3 4; do cert "lake-q$n" qd-lake "admin.lake-q$n" admin.qd-lake; done
CERT_OU=app cert core
drive lake-1 lake-p1 lake-p2 lake-p3 lake-p4 lake-q1 lake-q2 lake-q3 lake-q4
POOL="lake-p1,lake-p2,lake-p3,lake-p4:1"
export MOVE_TARGETS="lake-p1 lake-p2 lake-p3 lake-p4"

echo "== (a) the source: one machine, one drive"
WAN_ALIASES=qd-lake machine lake-1 source
r=$(ready lake-1)
[ "$r" != "not ready" ] || { ko "(a) the source starts"; logtail lake-1; logtail lake-1-gate; exit 1; }
py setup lake-1 >/dev/null && ok "(a) warehouse, backups store, users" || ko "(a) setup"
py put lake-1 qd-lake objs "$N" >/dev/null
py tables lake-1 bronze 6 >/dev/null && py tables lake-1 silver 4 >/dev/null &&
  ok "(a) $N objects, 10 Iceberg tables" || ko "(a) tables"
for t in 0 1 2; do py commit lake-1 bronze "t$t" round 1 >/dev/null; done
py put lake-1 qd-lake objs "$N" >/dev/null

echo "== (b) the target: lake-p{1...4}, one drive each"
for n in 1 2 3 4; do machine "lake-p$n" target "$POOL"; done
r=$(ready lake-p1 180)
[ "$r" != "not ready" ] && ok "(b) the target pool forms ($r)" || { ko "(b) the target forms"; logtail lake-p1; exit 1; }
# Its adapter's own admin user is made at the first call; RustFS takes a
# moment before it signs with it (a retryable `lake` answer meanwhile).
for i in $(seq 1 10); do
  a=$(adapter lake-p1 GET /move/inventory)
  case "$a" in "200 "*) break ;; esac
  sleep 1
done
case "$a" in "200 "*'"buckets":[]'*) ok "(b) the target's adapter: an empty lake" ;; *) ko "(b) target inventory: ${a:0:200}" ;; esac

echo "== (c) site replication through the gates"
(for i in $(seq 1 40); do
  [ -e "$D/stop-writer" ] && break
  py commit lake-1 bronze t3 round "$i" >/dev/null 2>&1
  py put lake-1 qd-lake "live/$i" 2 >/dev/null 2>&1
  sleep 1
done
touch "$D/writer-stopped") &
t0=$(date +%s)
# A target that has just formed may answer the site replication's peer
# calls 503 for a few seconds: the adapter says `retryable` and the core's
# move takes the step again, as here (at most 5 tries, 3 s apart).
for try in 1 2 3 4 5; do
  a=$(adapter lake-1 PUT /move/replication)
  case "$a" in "200 "*) break ;; *'"retryable":true'*) sleep 3 ;; *) break ;; esac
done
case "$a" in "200 "*'"replicating":true'*) ok "(c) PUT /move/replication (try $try)" ;; *) ko "(c) start: ${a:0:300}"; logtail lake-1 10 ;; esac
a=$(adapter lake-1 PUT /move/replication)
case "$a" in "200 "*) ok "(c) asked again: still one replication" ;; *) ko "(c) again: ${a:0:300}" ;; esac
synced() { # equal objects and bytes of every bucket of the source
  docker exec -i "$P-ctl" python3 - <<'PY'
import json, subprocess, sys
sys.path.insert(0, "/w"); import lab
def inv(n):
    import io, contextlib
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        lab.adapter(n, "GET", "/move/inventory")
    return json.loads(out.getvalue().split(" ", 1)[1])
s, t = inv("lake-1"), inv("lake-p1")
tb = {b["name"]: (b["objects"], b["bytes"]) for b in t["buckets"]}
diff = [b["name"] for b in s["buckets"] if tb.get(b["name"]) != (b["objects"], b["bytes"])]
print("in-sync" if not diff else "behind " + ",".join(diff))
PY
}
for i in $(seq 1 60); do
  s=$(synced)
  [ "$s" = in-sync ] && break
  sleep 2
done
[ "$s" = in-sync ] && ok "(c) every bucket equal on the target after $(($(date +%s) - t0)) s (writes going on)" ||
  ko "(c) not in sync: $s"

echo "== (d) freeze, metadata, replication removed, target settled"
touch "$D/stop-writer"
until [ -e "$D/writer-stopped" ]; do sleep 0.5; done
tf=$(date +%s)
for i in $(seq 1 30); do
  s=$(synced)
  [ "$s" = in-sync ] && break
  sleep 1
done
inv=$(adapter lake-1 GET /move/inventory | cut -d' ' -f2-)
printf '%s' "$inv" >"$D/inv.json"
keys=$(docker exec -i "$P-ctl" python3 -c 'import json,sys; t=json.load(sys.stdin)["tables"]; print(json.dumps({"keys":[x["location"].split("s3://",1)[1] for x in t]}))' <"$D/inv.json")
for i in $(seq 1 30); do
  m=$(adapter lake-p1 POST /move/present "$keys")
  case "$m" in '200 {"keys":[]}') break ;; esac
  sleep 1
done
[ "$m" = '200 {"keys":[]}' ] && ok "(d) every table's current metadata on the target" || ko "(d) present: ${m:0:300}"
a=$(adapter lake-1 DELETE /move/replication)
case "$a" in "200 "*'"replicating":false'*) ok "(d) DELETE /move/replication" ;; *) ko "(d) stop: ${a:0:300}" ;; esac
settle=$(docker exec -i "$P-ctl" python3 -c 'import json,sys; i=json.load(sys.stdin); print(json.dumps({"buckets":i["buckets"],"tables":i["tables"]}))' <"$D/inv.json")
a=$(adapter lake-p1 POST /move/settle "$settle")
case "$a" in "200 "*'"registered":10,"failed":[]'*) ok "(d) settled: ${a#200 } (freeze to settled $(($(date +%s) - tf)) s)" ;; *) ko "(d) settle: ${a:0:400}" ;; esac
a=$(adapter lake-p1 POST /move/settle "$settle")
case "$a" in "200 "*'"registered":10,"failed":[],"applied":[]'*) ok "(d) settled again: nothing to do" ;; *) ko "(d) settle again: ${a:0:400}" ;; esac

echo "== (e) the target holds the lake"
c=$(py check lake-p2 qd-lake objs)
[ "$c" = "$N/$N" ] && ok "(e) objects intact through lake-p2 ($c)" || ko "(e) objects: $c"
src=$(docker exec -i "$P-ctl" python3 -c 'import json,sys; print(sorted((t["namespace"],t["name"],t["location"]) for t in json.load(sys.stdin)["tables"]))' <"$D/inv.json")
dst=$(adapter lake-p3 GET /move/inventory | cut -d' ' -f2- | docker exec -i "$P-ctl" python3 -c 'import json,sys; print(sorted((t["namespace"],t["name"],t["location"]) for t in json.load(sys.stdin)["tables"]))')
[ "$src" = "$dst" ] && ok "(e) every table at the source's current metadata" || ko "(e) locations differ"
py commit lake-p1 bronze t0 after move >/dev/null && ok "(e) a commit on the target" || ko "(e) commit on the target"
e=$(docker exec -i "$P-ctl" python3 - <<'PY'

import sys; sys.path.insert(0, "/w"); import lab
c = lab.s3("lake-p4")
v = c.list_object_versions(Bucket=lab.WAREHOUSE, Prefix="objs/1")
print("versions of objs/1:", len([x for x in v.get("Versions", []) if x["Key"] == "objs/1"]))
cfg = {b: lab.bucket_config("lake-p4", b) for b in (lab.WAREHOUSE, lab.BACKUPS)}
src = {b: lab.bucket_config("lake-1", b) for b in (lab.WAREHOUSE, lab.BACKUPS)}
print("bucket rules equal to the source's:", cfg == src)
ver = [x for x in c.list_object_versions(Bucket=lab.BACKUPS)["Versions"] if x["Key"] == "b/1.qdb"][0]["VersionId"]
try:
    c.delete_object(Bucket=lab.BACKUPS, Key="b/1.qdb", VersionId=ver)
    print("locked version deleted: NOT kept")
except Exception as e:
    print("locked version's delete refused:", type(e).__name__)
for u in ("qslabtrino", "qslabbackups"):
    print("user", u, lab.call("lake-p4", "GET", f"/rustfs/admin/v3/user-info?accessKey={u}").status_code)
PY
)
expect() { case "$e" in *"$1"*) ok "(e) $1" ;; *) ko "(e) not: $1" ;; esac; }
expect "versions of objs/1: 2"
expect "bucket rules equal to the source's: True"
expect "locked version's delete refused"
expect "user qslabtrino 200"
expect "user qslabbackups 200"

echo "== (f) one machine of the four down"
docker stop "$P-lake-p4" >/dev/null
w=$(py put lake-p1 qd-lake down 20 2>&1 | tail -1)
c=$(py check lake-p2 qd-lake objs)
[ "$w" = 20 ] && [ "$c" = "$N/$N" ] && ok "(f) writes ($w) and reads ($c) with lake-p4 down" ||
  ko "(f) one down: writes $w, reads $c"

docker start "$P-lake-p4" >/dev/null
r=$(ready lake-p4 180)
[ "$r" != "not ready" ] && ok "(f) lake-p4 back ($r)" || ko "(f) lake-p4 back"

echo "== (g) a second pool joins live, through the adapter's reload"
PJ='{"nodes":["lake-p1","lake-p2","lake-p3","lake-p4"],"drives":1}'
QJ='{"nodes":["lake-q1","lake-q2","lake-q3","lake-q4"],"drives":1}'
QPOOL="lake-q1,lake-q2,lake-q3,lake-q4:1"
started() { docker inspect -f '{{.State.StartedAt}}' "$P-$1"; }
before=$(for n in 1 2 3 4; do started "lake-p$n"; done)
for n in 1 2 3 4; do machine "lake-q$n" - "$POOL $QPOOL"; done
# The node agent's next round on the running nodes: their file only.
for n in 1 2 3 4; do printf '%s\n' "$POOL $QPOOL" >"$D/qd-lake-p$n/lake/pools"; done
py probe https://lake-p1:9000 240 /tmp/g.probe >/dev/null 2>&1 &
probe=$!
t0=$(date +%s)
state=""
for _ in $(seq 1 40); do
  a=$(adapter lake-p1 POST /pools/reload "{\"pools\":[$PJ,$QJ]}")
  note "(g) reload: ${a:0:300}"
  case "$a" in "200 "*'"reloaded"'* | "200 "*'"current"'*) state=done; break ;; esac
  sleep 5
done
t1=$(date +%s)
[ "$state" = done ] && ok "(g) the reload took both pools in $((t1 - t0)) s" || ko "(g) reload"
a=$(adapter lake-q2 GET /pools/state)
case "$a" in "200 "*lake-p1*lake-q1*) ok "(g) the lake's pools, through a new node: both" ;; *) ko "(g) pools/state: ${a:0:300}" ;; esac
after=$(for n in 1 2 3 4; do started "lake-p$n"; done)
[ "$before" = "$after" ] && ok "(g) no node of the first pool restarted" || ko "(g) a node of the first pool restarted"
cfg=$(docker exec "$P-lake-p3" cat /run/rustfs-cfg/rustfs.env 2>&1)
case "$cfg" in *lake-q*) ok "(g) RustFS rewrote lake-p3's configuration file" ;; *) ko "(g) lake-p3's file: $cfg" ;; esac
w=$(py put lake-q1 qd-lake joined 20 2>&1 | tail -1)
c=$(py check lake-p2 qd-lake objs)
[ "$w" = 20 ] && [ "$c" = "$N/$N" ] && ok "(g) writes through lake-q1 ($w), reads through lake-p2 ($c)" ||
  ko "(g) writes $w, reads $c"
docker exec "$P-ctl" touch /tmp/probe-stop
wait "$probe"
docker exec "$P-ctl" rm -f /tmp/probe-stop
note "(g) the probe while it joined: $(py psum /tmp/g.probe 2>&1 | tail -1)"

echo "== (h) the first pool leaves: decommission, then the reload without it"
a=$(adapter lake-q1 POST /pools/decommission "$PJ")
case "$a" in "200 "*) ok "(h) its decommission started" ;; *) ko "(h) decommission: ${a:0:300}" ;; esac
t0=$(date +%s)
for _ in $(seq 1 120); do
  a=$(adapter lake-q1 GET /pools/state)
  case "$a" in *'"decommission":"complete"'*) break ;; esac
  sleep 5
done
t1=$(date +%s)
case "$a" in *'"decommission":"complete"'*) ok "(h) its decommission complete in $((t1 - t0)) s" ;; *) ko "(h) decommission: ${a:0:400}" ;; esac
py probe https://lake-q1:9000 120 /tmp/h.probe >/dev/null 2>&1 &
probe=$!
t0=$(date +%s)
state=""
for _ in $(seq 1 40); do
  a=$(adapter lake-q1 POST /pools/reload "{\"pools\":[$QJ]}")
  note "(h) reload: ${a:0:300}"
  case "$a" in "200 "*'"reloaded"'* | "200 "*'"current"'*) state=done; break ;; esac
  sleep 5
done
t1=$(date +%s)
[ "$state" = done ] && ok "(h) the reload took the second pool alone in $((t1 - t0)) s" || ko "(h) reload"
for n in 1 2 3 4; do printf '%s\n' "$QPOOL" >"$D/qd-lake-q$n/lake/pools"; docker stop "$P-lake-p$n" >/dev/null; done
c=$(py check lake-q2 qd-lake objs)
[ "$c" = "$N/$N" ] && ok "(h) objects on the pool left ($c)" || ko "(h) objects: $c"
dst=$(adapter lake-q3 GET /move/inventory | cut -d' ' -f2- | docker exec -i "$P-ctl" python3 -c 'import json,sys; print(sorted((t["namespace"],t["name"]) for t in json.load(sys.stdin)["tables"]))')
src=$(docker exec -i "$P-ctl" python3 -c 'import json,sys; print(sorted((t["namespace"],t["name"]) for t in json.load(sys.stdin)["tables"]))' <"$D/inv.json")
[ "$src" = "$dst" ] && ok "(h) every table in the catalog, no settle needed" || ko "(h) tables differ: $dst"
py commit lake-q4 bronze t1 after leave >/dev/null && ok "(h) a commit on the pool left" || ko "(h) commit after the leave"
docker exec "$P-ctl" touch /tmp/probe-stop
wait "$probe"
docker exec "$P-ctl" rm -f /tmp/probe-stop
note "(h) the probe while it left: $(py psum /tmp/h.probe 2>&1 | tail -1)"
# A node of the pool left restarted: it starts with its file's list.
docker restart "$P-lake-q2" >/dev/null
r=$(ready lake-q2 180)
[ "$r" != "not ready" ] && ok "(h) lake-q2 restarted on the new list ($r)" || { ko "(h) lake-q2 restart"; logtail lake-q2 10; }

[ "$FAILED" = 0 ] && echo "ALL OK" || echo "SOME FAILED"
exit "$FAILED"
