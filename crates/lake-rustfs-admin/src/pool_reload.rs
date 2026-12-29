//! The lake's pools changed in place (core decision 0110, amended for
//! RustFS 1.1.0): `POST /pools/reload` with every pool the lake must run,
//! in order. RustFS 1.1.0 refuses to start a node whose pool list differs
//! from its peers' (a strict prefix aside, while they serve), so a pool no
//! longer joins or leaves by restarting the nodes with another list: its
//! pool maintenance and hot reload switch every running node in place
//! (`/rustfs/admin/v3/pools/maintenance/{status,enter,exit}`,
//! `/pools/preflight`), and RustFS rewrites each node's startup file
//! (RUSTFS_CONFIG_FILE, compose/rustfs-drives.sh) itself.
//!
//! One call takes one step and says where the lake stands, so the core
//! asks again until it is `current`:
//!
//! - the list RustFS runs is the one asked: `current` (a maintenance left
//!   open by an earlier call is closed first, without applying);
//! - one more pool at the end: maintenance `expand`; the new pool's nodes,
//!   started with the whole list, wait in standby until the reload; the
//!   preflight not ready yet (a node not up, its drives not formatted):
//!   `waiting` with what it says; ready: maintenance left with the list
//!   applied, `reloaded`;
//! - a pool fewer (its decommission complete): maintenance `decommission`,
//!   the same steps; RustFS refuses the list while that pool still holds
//!   objects;
//! - anything else (a pool reordered, two at once, a pool changed):
//!   `400 invalid`.
//!
//! Verified with RustFS 1.1.0 (`tools/verify/rustfs_expand.sh`): a pool of
//! four nodes of one drive added and one taken out with no client error
//! and no node restarted. RustFS 1.0.7 has no such API: the call answers
//! the lake's refusal there.

use std::sync::Arc;
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::State;
use axum::http::HeaderMap;
use axum::Json;
use contracts::lake_admin::{Credentials, ErrorCode};
use serde_json::{json, Value};

use crate::pool_wire::{PoolSpec, PoolsReload, PoolsReloaded, ReloadState};
use crate::routes::{admin, body, Error};
use crate::rustfs::{call, code, Rustfs};

const LIST: &str = "/rustfs/admin/v3/pools/list";
const STATUS: &str = "/rustfs/admin/v3/pools/maintenance/status";
const ENTER: &str = "/rustfs/admin/v3/pools/maintenance/enter";
const EXIT: &str = "/rustfs/admin/v3/pools/maintenance/exit";
const PREFLIGHT: &str = "/rustfs/admin/v3/pools/preflight";
/// RustFS's own port, on which the nodes reach each other.
const PEER_PORT: u16 = 9000;
/// RustFS waits for every node to switch (its commit waits up to 210 s,
/// a joining node's activation 180 s).
const RELOAD_TIMEOUT: Duration = Duration::from_secs(300);

/// `POST /pools/reload`.
pub(crate) async fn reload_route(
    State(lake): State<Arc<Rustfs>>,
    map: HeaderMap,
    bytes: Bytes,
) -> Result<Json<PoolsReloaded>, Error> {
    let what = "POST pools/reload";
    let asked: PoolsReload = body(&bytes, what)?;
    let target = volumes(&asked.pools)
        .map_err(|e| Error::new(ErrorCode::Invalid, format!("{what}: {e}")))?;
    let keys = admin(&lake, &map, what).await?;
    reload(&lake, &keys, &target).await.map(Json)
}

/// The change from `running` to `target`: `None` when equal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Change {
    Expand,
    Decommission,
}

impl Change {
    fn mode(self) -> &'static str {
        match self {
            Change::Expand => "expand",
            Change::Decommission => "decommission",
        }
    }
}

/// What `target` asks of a lake running `running`: one pool more at the
/// end, one pool fewer anywhere (the others in their order), or nothing.
pub(crate) fn change(running: &[String], target: &[String]) -> Result<Option<Change>, String> {
    if running == target {
        return Ok(None);
    }
    if target.len() == running.len() + 1 && target.starts_with(running) {
        return Ok(Some(Change::Expand));
    }
    if target.len() + 1 == running.len() {
        let gone = (0..running.len()).any(|i| {
            let mut rest = running.to_vec();
            rest.remove(i);
            rest == target
        });
        if gone {
            return Ok(Some(Change::Decommission));
        }
    }
    Err(format!(
        "the lake runs {} pool(s) and the list asked is not one pool more at the end or one fewer: {}",
        running.len(),
        target.join(" ")
    ))
}

/// Each pool as RustFS names it, as compose/rustfs-drives.sh writes it:
/// one node of several drives `https://<node>:9000/data/{1...N}`, several
/// nodes (one name with consecutive numbers) `https://<prefix>{a...b}:9000`
/// then the drives' part.
pub(crate) fn volumes(pools: &[PoolSpec]) -> Result<Vec<String>, String> {
    if pools.is_empty() {
        return Err("no pool".into());
    }
    pools.iter().map(pattern).collect()
}

fn pattern(pool: &PoolSpec) -> Result<String, String> {
    let drives = match pool.drives {
        0 | 33.. => {
            return Err(format!(
                "a pool's nodes have {} drives: 1 to 32",
                pool.drives
            ))
        }
        1 => "/data/1".to_string(),
        n => format!("/data/{{1...{n}}}"),
    };
    let host = match pool.nodes.as_slice() {
        [] => return Err("a pool without nodes".into()),
        [one] => {
            if pool.drives < 2 {
                return Err(format!(
                    "a pool of one node needs two drives or more: {one}"
                ));
            }
            checked(one)?;
            one.clone()
        }
        [first, rest @ ..] => {
            checked(first)?;
            let (prefix, from) =
                numbered(first).ok_or_else(|| format!("a pool's node is not numbered: {first}"))?;
            let mut want = from;
            for node in rest {
                want += 1;
                if *node != format!("{prefix}{want}") {
                    return Err(format!(
                        "a pool's nodes are not one name with consecutive numbers: {}",
                        pool.nodes.join(",")
                    ));
                }
            }
            format!("{prefix}{{{from}...{want}}}")
        }
    };
    Ok(format!("https://{host}:{PEER_PORT}{drives}"))
}

/// A host's name: letters, digits and `-`, not at either end.
fn checked(name: &str) -> Result<(), String> {
    let fits = !name.is_empty()
        && name.len() <= 63
        && !name.starts_with('-')
        && !name.ends_with('-')
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
    if fits {
        Ok(())
    } else {
        Err(format!("not a machine's name: {name}"))
    }
}

/// `lake-3` → (`lake-`, 3); none without a number or with a leading zero.
fn numbered(name: &str) -> Option<(&str, u32)> {
    let digits = name.bytes().rev().take_while(u8::is_ascii_digit).count();
    let (prefix, number) = name.split_at(name.len() - digits);
    if prefix.is_empty() || number.is_empty() || (number.len() > 1 && number.starts_with('0')) {
        return None;
    }
    number.parse().ok().map(|n| (prefix, n))
}

/// One step towards `target`.
pub async fn reload(
    lake: &Rustfs,
    keys: &Credentials,
    target: &[String],
) -> Result<PoolsReloaded, Error> {
    let running = running(lake, keys).await?;
    let status = ask(
        lake,
        keys,
        "GET",
        STATUS,
        None,
        "GET pools/maintenance/status",
    )
    .await?;
    let active = status["active"].as_bool() == Some(true);
    let pending = !status["pendingCommit"].is_null();
    let change = change(&running, target).map_err(|e| Error::new(ErrorCode::Invalid, e))?;
    let Some(change) = change else {
        if active && !pending {
            // Left open by an earlier call whose change is done, or by a
            // person: closed without applying anything.
            close_unapplied(lake, keys).await?;
            tracing::info!("the lake's pool maintenance closed: the lake runs the pools asked");
        }
        return Ok(PoolsReloaded {
            state: ReloadState::Current,
            detail: None,
        });
    };
    let mode = change.mode();
    if active && status["mode"].as_str() != Some(mode) && !pending {
        close_unapplied(lake, keys).await?;
    }
    if !active || (status["mode"].as_str() != Some(mode) && !pending) {
        enter(lake, keys, mode, target).await?;
    }
    let asked = json!({"mode": mode, "volumes": target});
    if !pending {
        let preflight = ask(
            lake,
            keys,
            "POST",
            PREFLIGHT,
            Some(asked.clone()),
            "POST pools/preflight",
        )
        .await?;
        if preflight["ready"].as_bool() != Some(true)
            || preflight["readyForHotReload"].as_bool() == Some(false)
        {
            let detail = failing(&preflight);
            tracing::info!(mode, %detail, "the lake's pool reload waits: its preflight is not ready");
            return Ok(PoolsReloaded {
                state: ReloadState::Waiting,
                detail: Some(detail),
            });
        }
    }
    let mut exit = asked;
    exit["apply"] = json!(true);
    let out = ask(
        lake,
        keys,
        "POST",
        EXIT,
        Some(exit),
        "POST pools/maintenance/exit",
    )
    .await?;
    let reloaded = out["reloaded"].as_bool() == Some(true);
    let exited = out["maintenanceExited"].as_bool() == Some(true);
    if reloaded && exited {
        tracing::info!(
            mode,
            from = out["previousPoolCount"].as_u64().unwrap_or(0),
            to = out["newPoolCount"].as_u64().unwrap_or(0),
            "the lake's pools reloaded in place"
        );
        return Ok(PoolsReloaded {
            state: ReloadState::Reloaded,
            detail: None,
        });
    }
    // A node not switched yet: RustFS keeps the commit pending and takes it
    // again on the next exit.
    let detail = format!(
        "not every node switched yet (reloaded {reloaded}, maintenance left {exited}): {}",
        short(&out["pendingCommit"].to_string())
    );
    tracing::warn!(mode, %detail, "the lake's pool reload is pending");
    Ok(PoolsReloaded {
        state: ReloadState::Waiting,
        detail: Some(detail),
    })
}

/// Closes an open pool maintenance without applying anything.
async fn close_unapplied(lake: &Rustfs, keys: &Credentials) -> Result<(), Error> {
    let _ = ask(
        lake,
        keys,
        "POST",
        EXIT,
        Some(json!({"apply": false})),
        "POST pools/maintenance/exit",
    )
    .await?;
    Ok(())
}

/// Opens the pool maintenance for `mode`, towards `target`.
async fn enter(
    lake: &Rustfs,
    keys: &Credentials,
    mode: &str,
    target: &[String],
) -> Result<(), Error> {
    let body =
        json!({"mode": mode, "reason": format!("government-data: pools {}", target.join(" "))});
    let entered = ask(
        lake,
        keys,
        "POST",
        ENTER,
        Some(body),
        "POST pools/maintenance/enter",
    )
    .await?;
    if entered["active"].as_bool() != Some(true) {
        return Err(Error::new(
            ErrorCode::Lake,
            "POST pools/maintenance/enter: not active after it",
        ));
    }
    tracing::info!(mode, "the lake's pool maintenance entered");
    Ok(())
}

/// The pools RustFS runs, in order, each its `cmdline`.
async fn running(lake: &Rustfs, keys: &Credentials) -> Result<Vec<String>, Error> {
    let list = ask(lake, keys, "GET", LIST, None, "GET pools/list").await?;
    let pools = list
        .as_array()
        .ok_or_else(|| Error::new(ErrorCode::Lake, "GET pools/list: not a list"))?;
    let mut out: Vec<(u64, String)> = pools
        .iter()
        .map(|p| {
            (
                p["id"].as_u64().unwrap_or(0),
                p["cmdline"].as_str().unwrap_or_default().to_string(),
            )
        })
        .collect();
    out.sort_by_key(|(id, _)| *id);
    Ok(out.into_iter().map(|(_, c)| c).collect())
}

/// What a preflight says is not ready, in a few words: its errors, else
/// its failing checks' titles and summaries, else its summary.
pub(crate) fn failing(preflight: &Value) -> String {
    let mut said: Vec<String> = preflight["errors"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|v| v.as_str().map(str::to_string))
        .collect();
    if said.is_empty() {
        for item in preflight["checks"].as_array().into_iter().flatten() {
            if item["status"].as_str() == Some("fail") {
                let title = item["title"].as_str().unwrap_or("check");
                let summary = item["summary"].as_str().unwrap_or("");
                said.push(format!("{title}: {summary}"));
            }
        }
    }
    if said.is_empty() {
        said.push(
            preflight["summary"]
                .as_str()
                .unwrap_or("not ready")
                .to_string(),
        );
    }
    said.dedup();
    short(&said.join("; "))
}

fn short(s: &str) -> String {
    s.chars().take(600).collect()
}

/// A signed admin call answering JSON; RustFS's refusal otherwise (`409`
/// for a conflict or a precondition it names, `unavailable` when not
/// served yet).
async fn ask(
    lake: &Rustfs,
    keys: &Credentials,
    method: &str,
    path: &str,
    body: Option<Value>,
    what: &str,
) -> Result<Value, Error> {
    let base = lake.base(&lake.source);
    let mut one = call(&base, method, path.into(), &[]);
    if let Some(b) = body {
        one.body = serde_json::to_vec(&b).unwrap_or_default();
        one.headers.push(("content-type", "application/json"));
    }
    one.timeout = Some(RELOAD_TIMEOUT);
    let (status, text) = lake
        .send(keys, one)
        .await
        .map_err(|e| Error::new(ErrorCode::Unavailable, format!("{what}: {e}")))?;
    if status == 200 {
        return serde_json::from_str(&text)
            .map_err(|_| Error::new(ErrorCode::Lake, format!("{what}: not JSON")));
    }
    let said = format!(
        "{what}: HTTP {status} {} {}",
        code(&text),
        short(&text.replace('\n', " "))
    );
    let kind = match status {
        409 | 412 => ErrorCode::Conflict,
        502..=504 => ErrorCode::Unavailable,
        _ => ErrorCode::Lake,
    };
    Err(Error::new(kind, said.trim_end().to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec(nodes: &[&str], drives: u32) -> PoolSpec {
        PoolSpec {
            nodes: nodes.iter().map(|s| s.to_string()).collect(),
            drives,
        }
    }

    #[test]
    fn pools_are_named_as_the_drives_script_names_them() {
        let v = volumes(&[
            spec(&["lake-p1", "lake-p2", "lake-p3", "lake-p4"], 1),
            spec(&["lake-2"], 4),
            spec(&["lake-q9", "lake-q10"], 2),
        ])
        .unwrap();
        assert_eq!(
            v,
            [
                "https://lake-p{1...4}:9000/data/1",
                "https://lake-2:9000/data/{1...4}",
                "https://lake-q{9...10}:9000/data/{1...2}",
            ]
        );
        assert!(volumes(&[]).is_err());
        assert!(
            volumes(&[spec(&["lake-1"], 1)]).is_err(),
            "one node of one drive"
        );
        assert!(
            volumes(&[spec(&["lake-1", "lake-3"], 1)]).is_err(),
            "not consecutive"
        );
        assert!(
            volumes(&[spec(&["lake-01", "lake-02"], 1)]).is_err(),
            "leading zero"
        );
        assert!(
            volumes(&[spec(&["lake", "lake2"], 1)]).is_err(),
            "not numbered"
        );
        assert!(volumes(&[spec(&["a b", "a c"], 1)]).is_err(), "not a name");
        assert!(volumes(&[spec(&["lake-1", "lake-2"], 0)]).is_err());
        assert!(volumes(&[spec(&["lake-1", "lake-2"], 33)]).is_err());
    }

    #[test]
    fn a_change_is_one_pool_more_at_the_end_or_one_fewer() {
        let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        assert_eq!(change(&s(&["a"]), &s(&["a"])).unwrap(), None);
        assert_eq!(
            change(&s(&["a"]), &s(&["a", "b"])).unwrap(),
            Some(Change::Expand)
        );
        assert_eq!(
            change(&s(&["a", "b"]), &s(&["b"])).unwrap(),
            Some(Change::Decommission)
        );
        assert_eq!(
            change(&s(&["a", "b", "c"]), &s(&["a", "c"])).unwrap(),
            Some(Change::Decommission)
        );
        assert!(
            change(&s(&["a"]), &s(&["b", "a"])).is_err(),
            "a pool before"
        );
        assert!(
            change(&s(&["a"]), &s(&["a", "b", "c"])).is_err(),
            "two at once"
        );
        assert!(
            change(&s(&["a", "b"]), &s(&["b", "a"])).is_err(),
            "reordered"
        );
        assert!(
            change(&s(&["a", "b", "c"]), &s(&["c"])).is_err(),
            "two fewer"
        );
        assert!(change(&s(&["a", "b"]), &s(&["a", "c"])).is_err(), "changed");
    }

    #[test]
    fn a_preflight_says_its_failing_checks() {
        let v = serde_json::json!({"ready": false, "errors": [], "summary": "s", "checks": [
            {"id": "a", "status": "pass", "title": "Syntax", "summary": "ok"},
            {"id": "b", "status": "fail", "title": "Peer reachability", "summary": "lake-q3 unreachable"}]});
        assert_eq!(failing(&v), "Peer reachability: lake-q3 unreachable");
        let v = serde_json::json!({"ready": false, "errors": ["peer `lake-q3:9000` is still initializing"]});
        assert_eq!(failing(&v), "peer `lake-q3:9000` is still initializing");
        assert_eq!(
            failing(&serde_json::json!({"ready": false, "summary": "1 failing"})),
            "1 failing"
        );
        assert_eq!(failing(&serde_json::json!({"ready": false})), "not ready");
    }
}
