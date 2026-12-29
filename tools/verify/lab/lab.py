"""The lake labs' control side, run in the control container (lab.sh `py`).

Every call is signed with the lab's root keys (/d/root.env, never printed)
and presents the client's certificate of the lab's CA (/d/tls-cli), as the
nodes require. Commands (python3 /w/lab.py CMD ARGS…):

  ready NODE SECS                  until ListBuckets answers 200
  admin NODE METHOD PATH [JSON]    a signed admin call: status and body (short)
  field NODE METHOD PATH JSON KEY… a signed admin call: status and those JSON fields
  put NODE BUCKET PREFIX N [SIZE]  N objects, their hashes kept in /tmp/sums-PREFIX
  check NODE BUCKET PREFIX         how many of PREFIX read back intact
  setup NODE                       the source lake as a lake-rustfs lake has it
  tables NODE NS N                 N Iceberg tables in NS (RustFS writes metadata)
  commit NODE NS TABLE KEY VALUE   one catalog commit: a property set
  locations NODE NS                each table's metadata-location, as JSON
  inventory NODE                   buckets: objects, bytes, versioning, lock, lifecycle
  move SRC DST                     the move, timed (see `move`)
  probe GATE SECS OUT              a client through GATE: PUT/GET/PUT-new every 0.25 s
  psum OUT                         errors and the longest gap without a success
  usage NODE                       each pool's used and total bytes
  snapshot NODE OUT                tables' metadata-locations and buckets' rules into OUT
  resettle NODE SAVED              table bucket enabled, tables registered, rules again
"""
import hashlib
import json
import os
import sys
import time

import boto3
import requests
from botocore.auth import S3SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.config import Config
from botocore.credentials import Credentials

CA = "/d/ca.crt"
CERT = ("/d/tls-cli/client_cert.pem", "/d/tls-cli/client_key.pem")
WAREHOUSE = "qd-lake"
BACKUPS = "qd-store-core-backups"
X = "http://s3.amazonaws.com/doc/2006-03-01/"


def root():
    env = dict(line.strip().split("=", 1) for line in open("/d/root.env") if "=" in line)
    return env["RUSTFS_ACCESS_KEY"], env["RUSTFS_SECRET_KEY"]


def base(node):
    return node if "://" in node else f"https://{node}:9000"


def call(node, method, path, body=b"", headers=None, timeout=30):
    if isinstance(body, (dict, list)):
        body = json.dumps(body).encode()
    elif isinstance(body, str):
        body = body.encode()
    h = {"x-amz-content-sha256": hashlib.sha256(body).hexdigest()}
    h.update(headers or {})
    url = base(node) + path
    aws = AWSRequest(method=method, url=url, data=body, headers=h)
    S3SigV4Auth(Credentials(*root()), "s3", "us-east-1").add_auth(aws)
    verify = CA if url.startswith("https") else False
    return requests.request(method, url, data=body, headers=dict(aws.headers), timeout=timeout,
                            verify=verify, cert=CERT if url.startswith("https") else None)


def s3(node, retries=1, read=20):
    ak, sk = root()
    url = base(node)
    return boto3.client("s3", endpoint_url=url, aws_access_key_id=ak, aws_secret_access_key=sk,
                        region_name="us-east-1", verify=CA if url.startswith("https") else False,
                        config=Config(s3={"addressing_style": "path"}, retries={"max_attempts": retries},
                                      connect_timeout=3, read_timeout=read,
                                      client_cert=CERT if url.startswith("https") else None))


def ready(node, secs):
    t0 = time.time()
    while time.time() - t0 < float(secs):
        try:
            if call(node, "GET", "/", timeout=3).status_code == 200:
                print(f"ready {time.time() - t0:.0f}s")
                return
        except Exception:
            pass
        time.sleep(1)
    print("not ready")


def admin(node, method, path, body=""):
    r = call(node, method, path, json.loads(body) if body else b"")
    print(r.status_code, r.text[:600])


def field(node, method, path, body="", *keys):
    """A signed admin call; prints the status and, for each KEY (a.b for
    nested), its JSON value, or the whole body when none is given."""
    r = call(node, method, path, json.loads(body) if body else b"", timeout=400)
    try:
        doc = r.json()
    except ValueError:
        print(r.status_code, r.text[:600])
        return
    if not keys:
        print(r.status_code, json.dumps(doc)[:4000])
        return
    out = {}
    for k in keys:
        v = doc
        for part in k.split("."):
            v = v.get(part) if isinstance(v, dict) else None
        out[k] = v
    print(r.status_code, json.dumps(out))


def put(node, bucket, prefix, n, size=65536):
    c = s3(node)
    sums = {}
    for i in range(int(n)):
        data = os.urandom(int(size))
        key = f"{prefix}/{i}"
        c.put_object(Bucket=bucket, Key=key, Body=data)
        sums[key] = hashlib.sha256(data).hexdigest()
    json.dump(sums, open(f"/tmp/sums-{prefix.replace('/', '_')}", "w"))
    print(len(sums))


def check(node, bucket, prefix):
    c = s3(node)
    sums = json.load(open(f"/tmp/sums-{prefix.replace('/', '_')}"))
    good, first = 0, None
    for key, h in sums.items():
        try:
            if hashlib.sha256(c.get_object(Bucket=bucket, Key=key)["Body"].read()).hexdigest() == h:
                good += 1
        except Exception as e:
            first = first or f"{key}: {e}"[:300]
    print(f"{good}/{len(sums)}")
    if first:
        print(first, file=sys.stderr)


def okay(r, what):
    if r.status_code not in (200, 204):
        raise SystemExit(f"{what}: HTTP {r.status_code} {r.text[:300]}")


TRINO_POLICY = {"Version": "2012-10-17", "Statement": [
    {"Effect": "Allow", "Action": ["s3:*"], "Resource": [f"arn:aws:s3:::{WAREHOUSE}", f"arn:aws:s3:::{WAREHOUSE}/*"]}]}
BACKUPS_POLICY = {"Version": "2012-10-17", "Statement": [
    {"Effect": "Allow", "Action": ["s3:*"], "Resource": [f"arn:aws:s3:::{BACKUPS}", f"arn:aws:s3:::{BACKUPS}/*"]}]}


def setup(node):
    """The warehouse (versioned, 7-day noncurrent expiry, table bucket), the
    backups store (object lock COMPLIANCE 1 day, `qd-noncurrent`), two users
    with their policies, as the adapter makes them."""
    c = s3(node)
    c.create_bucket(Bucket=WAREHOUSE)
    c.put_bucket_versioning(Bucket=WAREHOUSE, VersioningConfiguration={"Status": "Enabled"})
    c.put_bucket_lifecycle_configuration(Bucket=WAREHOUSE, LifecycleConfiguration={"Rules": [
        {"ID": "qd-noncurrent", "Filter": {"Prefix": ""}, "Status": "Enabled",
         "NoncurrentVersionExpiration": {"NoncurrentDays": 7}}]})
    okay(call(node, "PUT", f"/iceberg/v1/buckets/{WAREHOUSE}"), "table bucket")
    c.create_bucket(Bucket=BACKUPS, ObjectLockEnabledForBucket=True)
    c.put_object_lock_configuration(Bucket=BACKUPS, ObjectLockConfiguration={
        "ObjectLockEnabled": "Enabled", "Rule": {"DefaultRetention": {"Mode": "COMPLIANCE", "Days": 1}}})
    c.put_bucket_lifecycle_configuration(Bucket=BACKUPS, LifecycleConfiguration={"Rules": [
        {"ID": "qd-noncurrent", "Filter": {"Prefix": ""}, "Status": "Enabled",
         "NoncurrentVersionExpiration": {"NoncurrentDays": 1}}]})
    c.put_object(Bucket=BACKUPS, Key="b/1.qdb", Body=os.urandom(5000))
    for name, pol, user in (("qd-trino", TRINO_POLICY, "qslabtrino"), ("qd-backups", BACKUPS_POLICY, "qslabbackups")):
        okay(call(node, "PUT", f"/rustfs/admin/v3/add-canned-policy?name={name}", pol), "policy")
        okay(call(node, "PUT", f"/rustfs/admin/v3/add-user?accessKey={user}",
                  {"secretKey": hashlib.sha256(user.encode()).hexdigest()[:40], "status": "enabled"}), "user")
        okay(call(node, "PUT", f"/rustfs/admin/v3/set-user-or-group-policy?policyName={name}"
                               f"&userOrGroup={user}&isGroup=false"), "attach")
    print("setup")


SCHEMA = {"type": "struct", "schema-id": 0, "fields": [
    {"id": 1, "name": "id", "required": False, "type": "long"},
    {"id": 2, "name": "v", "required": False, "type": "string"}]}


def tables(node, ns, n):
    r = call(node, "POST", f"/iceberg/v1/{WAREHOUSE}/namespaces", {"namespace": [ns], "properties": {}})
    if r.status_code not in (200, 409):
        okay(r, "namespace")
    for i in range(int(n)):
        okay(call(node, "POST", f"/iceberg/v1/{WAREHOUSE}/namespaces/{ns}/tables",
                  {"name": f"t{i}", "schema": SCHEMA}), f"table t{i}")
    print(n)


def commit(node, ns, table, key, value):
    body = {"requirements": [], "updates": [{"action": "set-properties", "updates": {key: value}}]}
    r = call(node, "POST", f"/iceberg/v1/{WAREHOUSE}/namespaces/{ns}/tables/{table}", body)
    okay(r, "commit")
    print(r.json()["metadata-location"])


def table_locations(node):
    out = {}
    r = call(node, "GET", f"/iceberg/v1/{WAREHOUSE}/namespaces")
    for ns in [n[0] for n in r.json().get("namespaces", [])]:
        listed = call(node, "GET", f"/iceberg/v1/{WAREHOUSE}/namespaces/{ns}/tables").json()
        for t in listed.get("identifiers", []):
            loaded = call(node, "GET", f"/iceberg/v1/{WAREHOUSE}/namespaces/{ns}/tables/{t['name']}").json()
            out[f"{ns}.{t['name']}"] = loaded["metadata-location"]
    return out


def locations(node, _ns=""):
    print(json.dumps(table_locations(node), sort_keys=True))


def listing(node, bucket):
    c = s3(node)
    out = {}
    for page in c.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for o in page.get("Contents", []):
            out[o["Key"]] = o["Size"]
    return out


def bucket_config(node, bucket):
    def text(path):
        r = call(node, "GET", f"/{bucket}?{path}")
        return r.text if r.status_code == 200 else f"HTTP {r.status_code}"
    return {"versioning": "Enabled" in text("versioning"),
            "lock": text("object-lock").replace(" ", ""),
            "lifecycle": text("lifecycle").replace(" ", "")}


def inventory(node):
    c = s3(node)
    out = {}
    for b in c.list_buckets()["Buckets"]:
        items = listing(node, b["Name"])
        out[b["Name"]] = {"objects": len(items), "bytes": sum(items.values()), **bucket_config(node, b["Name"])}
    print(json.dumps(out, sort_keys=True))


def settle_on(dst, locs, configs, log):
    """DST table-enabled, each table registered at its location, the
    buckets' lock and lifecycle applied again where they differ (as the
    adapter's move/settle does)."""
    okay(call(dst, "PUT", f"/iceberg/v1/buckets/{WAREHOUSE}"), "table-enable")
    for ns in sorted({k.split(".")[0] for k in locs}):
        call(dst, "POST", f"/iceberg/v1/{WAREHOUSE}/namespaces", {"namespace": [ns], "properties": {}})
    bad = 0
    for k, loc in locs.items():
        ns, name = k.split(".", 1)
        r = call(dst, "POST", f"/iceberg/v1/{WAREHOUSE}/namespaces/{ns}/register",
                 {"name": name, "metadata-location": loc})
        bad += r.status_code >= 300 and r.status_code != 409
    log(f"registered {len(locs) - bad}, failed {bad}")
    after = {b: bucket_config(dst, b) for b in (WAREHOUSE, BACKUPS)}
    for b, want in configs.items():
        for what in ("lock", "lifecycle"):
            if after[b][what] != want[what] and not want[what].startswith("HTTP"):
                sub = "object-lock" if what == "lock" else "lifecycle"
                r = call(dst, "PUT", f"/{b}?{sub}", want[what],
                         headers={"content-md5": __import__("base64").b64encode(
                             hashlib.md5(want[what].encode()).digest()).decode()})
                log(f"{b} {what} applied again: {r.status_code}")


def snapshot(node, out):
    """Every table's current metadata and the buckets' rules, kept in OUT
    (what the core keeps before a pool leaves)."""
    snap = {"locations": table_locations(node),
            "configs": {b: bucket_config(node, b) for b in (WAREHOUSE, BACKUPS)}}
    json.dump(snap, open(out, "w"))
    print(len(snap["locations"]))


def resettle(node, saved):
    """What a pool's removal is followed by: the catalog made again on the
    pools left from a snapshot."""
    snap = json.load(open(saved))
    settle_on(node, snap["locations"], snap["configs"], print)
    now = table_locations(node)
    same = sum(now.get(k) == v for k, v in snap["locations"].items())
    after = {b: bucket_config(node, b) for b in (WAREHOUSE, BACKUPS)}
    print(json.dumps({"tables": f"{same}/{len(snap['locations'])}",
                      "rules_equal": after == snap["configs"]}))


def move(src, dst):
    """The move as the core drives it through the adapters: site replication
    from SRC (named qd-lake) to DST (a pool's first node), in sync, freeze,
    every table's current metadata file on DST, replication removed, DST
    table-enabled, each table registered at SRC's location, the buckets'
    rules applied again. Prints a timeline."""
    t0 = time.time()

    def log(m):
        print(f"[{time.time() - t0:6.1f}s] {m}", flush=True)
    ak, sk = root()
    sites = [{"name": "qd-lake-source", "endpoints": f"https://{src}:9000", "accessKey": ak, "secretKey": sk},
             {"name": "qd-lake-target", "endpoints": f"https://{dst}:9000", "accessKey": ak, "secretKey": sk}]
    r = call(src, "PUT", "/rustfs/admin/v3/site-replication/add", sites, timeout=120)
    log(f"site-replication/add {r.status_code} {r.text[:200]}")
    if r.status_code != 200:
        return
    while True:
        miss = {b: [k for k, s in listing(src, b).items() if listing(dst, b).get(k) != s]
                for b in (WAREHOUSE, BACKUPS)}
        n = sum(len(v) for v in miss.values())
        if n == 0:
            break
        log(f"missing on target: {n}")
        time.sleep(2)
    log("in sync")
    open("/tmp/freeze", "w").close()
    tf = time.time()
    log("freeze")
    time.sleep(1)
    locs = table_locations(src)
    while True:
        gone = [v for v in locs.values()
                if call(dst, "HEAD", "/" + v.split("s3://", 1)[1]).status_code != 200]
        if not gone:
            break
        log(f"current metadata files not on target yet: {len(gone)}")
        time.sleep(1)
    log(f"every table's current metadata file is on the target ({len(locs)})")
    configs = {b: bucket_config(src, b) for b in (WAREHOUSE, BACKUPS)}
    r = call(src, "PUT", "/rustfs/admin/v3/site-replication/remove", {"all": True})
    log(f"site-replication/remove {r.status_code}")
    settle_on(dst, locs, configs, log)
    log(f"freeze to registered {time.time() - tf:.1f}s")
    print(json.dumps({"locations": locs, "configs": configs}), file=open("/tmp/move.json", "w"))


def probe(gate, secs, out):
    c = s3(gate if "://" in gate else f"http://{gate}:9000", retries=1, read=30)
    end = time.time() + float(secs)
    n = 0
    with open(out, "a") as f:
        while time.time() < end and not os.path.exists("/tmp/probe-stop"):
            for op in ("put", "get", "new"):
                t = time.time()
                try:
                    if op == "put":
                        c.put_object(Bucket=WAREHOUSE, Key=f"probe/k{n % 40}", Body=os.urandom(16384))
                    elif op == "get":
                        c.get_object(Bucket=WAREHOUSE, Key=f"probe/k{n % 40}")["Body"].read()
                    else:
                        c.put_object(Bucket=WAREHOUSE, Key=f"probe-new/{int(t * 1000)}-{n}", Body=os.urandom(4096))
                    f.write(f"{t:.3f} {op} ok {time.time() - t:.3f}\n")
                except Exception as e:
                    f.write(f"{t:.3f} {op} err {type(e).__name__} {str(e)[:80]}\n")
            f.flush()
            n += 1
            time.sleep(0.25)
    open(out + ".done", "w").close()


def psum(out):
    lines = [x.split(" ", 4) for x in open(out) if x.strip()]
    errs = [x for x in lines if x[2] == "err"]
    oks = [float(x[0]) for x in lines if x[2] == "ok"]
    gap = max((b - a for a, b in zip(oks, oks[1:])), default=0)
    print(json.dumps({"ops": len(lines), "errors": len(errs), "longest_gap_s": round(gap, 1),
                      "first_errors": [" ".join(x[1:]) for x in errs[:3]]}))


def new_objects(node, _out=""):
    """How many probe-new objects read back through NODE, of those listed by it."""
    c = s3(node)
    keys = list(listing(node, WAREHOUSE))
    keys = [k for k in keys if k.startswith("probe-new/")]
    good = 0
    for k in keys:
        try:
            c.head_object(Bucket=WAREHOUSE, Key=k)
            good += 1
        except Exception:
            pass
    print(f"{good}/{len(keys)}")


def adapter(node, method, path, body=""):
    """A call to NODE's adapter as the core makes it: by SNI admin.NODE
    through its gate, with the core's certificate (OU=app)."""
    r = requests.request(method, f"https://admin.{node}:9000/lake-admin/v1{path}",
                         data=body.encode() if body else None,
                         headers={"content-type": "application/json"} if body else {},
                         verify=CA, cert=("/d/tls-core/client_cert.pem", "/d/tls-core/client_key.pem"),
                         timeout=300)
    print(r.status_code, r.text)


def usage(node):
    r = call(node, "GET", "/rustfs/admin/v3/pools/list")
    out = []
    for p in r.json():
        out.append({k: p.get(k) for k in ("id", "cmdline", "totalSize", "currentSize")})
    print(json.dumps(out))


if __name__ == "__main__":
    cmd, *args = sys.argv[1:]
    {"ready": ready, "admin": admin, "field": field, "put": put, "check": check, "setup": setup, "tables": tables,
     "commit": commit, "locations": locations, "inventory": inventory, "move": move, "probe": probe,
     "psum": psum, "usage": usage, "snapshot": snapshot, "resettle": resettle, "adapter": adapter, "new": new_objects}[cmd](*args)
