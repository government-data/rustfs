//! A lake's pools and taking one out (core decision 0108): RustFS's admin
//! pool routes (1.0.5 to 1.1.0), signed with the adapter's admin keys. Verified with
//! `tools/verify/rustfs_decommission.sh`: `pools/list` answers each pool's
//! `cmdline` (the pattern its nodes and drives are named by), its space and
//! its decommission; `pools/decommission?pool=<id>&by-id=true` starts one
//! (asked of any node, RustFS hands it to the pool's first) and refuses the
//! last active pool or one already out; `pools/cancel` stops it and leaves
//! the pool `blocked` until `pools/clear`, which makes it active again.
//! The core names a pool by its nodes, never by its index, which changes
//! once a pool leaves the list.

use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::State;
use axum::http::HeaderMap;
use axum::Json;
use contracts::lake_admin::{Credentials, ErrorCode};
use serde_json::Value;

use crate::pool_wire::{Decommission, DecommissionProgress, PoolRef, PoolState, PoolsState};
use crate::routes::{admin, body, Error};
use crate::rustfs::{call, code, Rustfs};

/// `GET /pools/state`.
pub(crate) async fn state_route(
    State(lake): State<Arc<Rustfs>>,
    map: HeaderMap,
) -> Result<Json<PoolsState>, Error> {
    let keys = admin(&lake, &map, "GET pools/state").await?;
    state(&lake, &keys).await.map(Json)
}

/// `POST /pools/decommission`.
pub(crate) async fn decommission_route(
    State(lake): State<Arc<Rustfs>>,
    map: HeaderMap,
    bytes: Bytes,
) -> Result<Json<PoolState>, Error> {
    let what = "POST pools/decommission";
    let pool: PoolRef = body(&bytes, what)?;
    let keys = admin(&lake, &map, what).await?;
    decommission(&lake, &keys, &pool).await.map(Json)
}

/// `POST /pools/decommission/cancel`.
pub(crate) async fn cancel_route(
    State(lake): State<Arc<Rustfs>>,
    map: HeaderMap,
    bytes: Bytes,
) -> Result<Json<PoolState>, Error> {
    let what = "POST pools/decommission/cancel";
    let pool: PoolRef = body(&bytes, what)?;
    let keys = admin(&lake, &map, what).await?;
    cancel(&lake, &keys, &pool).await.map(Json)
}

const LIST: &str = "/rustfs/admin/v3/pools/list";
const START: &str = "/rustfs/admin/v3/pools/decommission";
const CANCEL: &str = "/rustfs/admin/v3/pools/cancel";
const CLEAR: &str = "/rustfs/admin/v3/pools/clear";

/// Every pool the lake runs now.
pub async fn state(lake: &Rustfs, keys: &Credentials) -> Result<PoolsState, Error> {
    let what = "GET pools/state";
    let base = lake.base(&lake.source);
    let answer = lake.send(keys, call(&base, "GET", LIST.into(), &[])).await;
    let (status, text) = answer.map_err(|e| Error::new(ErrorCode::Lake, format!("{what}: {e}")))?;
    if status != 200 {
        return Err(refused(what, status, &text));
    }
    let list: Vec<Value> = serde_json::from_str(&text)
        .map_err(|_| Error::new(ErrorCode::Lake, format!("{what}: pools/list is not a list")))?;
    let pools = list
        .iter()
        .map(|p| read(p, &lake.node))
        .collect::<Option<Vec<_>>>();
    let unread = || Error::new(ErrorCode::Lake, format!("{what}: a pool without its id"));
    Ok(PoolsState {
        pools: pools.ok_or_else(unread)?,
    })
}

/// The decommission of the pool of `pool.nodes` started; its state then.
pub async fn decommission(
    lake: &Rustfs,
    keys: &Credentials,
    pool: &PoolRef,
) -> Result<PoolState, Error> {
    let what = "POST pools/decommission";
    let found = find(lake, keys, pool, what).await?;
    admin_post(lake, keys, START, found.index, what).await?;
    tracing::info!(pool = %pool.nodes.join(","), index = found.index, "a pool's decommission started");
    find(lake, keys, pool, what).await
}

/// The pool's decommission stopped and the pool active again: RustFS's
/// cancel when it runs, then its clear (a canceled or failed pool stays
/// blocked without it). What moved stays where it went.
pub async fn cancel(lake: &Rustfs, keys: &Credentials, pool: &PoolRef) -> Result<PoolState, Error> {
    let what = "POST pools/decommission/cancel";
    let found = find(lake, keys, pool, what).await?;
    match found.decommission {
        Decommission::None => return Ok(found),
        Decommission::Complete => {
            let message = format!("{what}: the pool's decommission is complete");
            return Err(Error::new(ErrorCode::Conflict, message));
        }
        Decommission::Running => admin_post(lake, keys, CANCEL, found.index, what).await?,
        Decommission::Failed | Decommission::Canceled => {}
    }
    admin_post(lake, keys, CLEAR, found.index, what).await?;
    tracing::info!(pool = %pool.nodes.join(","), index = found.index, "a pool's decommission canceled");
    find(lake, keys, pool, what).await
}

/// The pool whose nodes are `pool.nodes`, or `404 unknown`.
async fn find(
    lake: &Rustfs,
    keys: &Credentials,
    pool: &PoolRef,
    what: &str,
) -> Result<PoolState, Error> {
    let mut wanted = pool.nodes.clone();
    wanted.sort();
    if wanted.is_empty() {
        return Err(Error::new(ErrorCode::Invalid, format!("{what}: no nodes")));
    }
    let all = state(lake, keys).await?;
    let found = all.pools.into_iter().find(|p| {
        let mut nodes = p.nodes.clone();
        nodes.sort();
        nodes == wanted
    });
    let message = || format!("{what}: no pool of {}", pool.nodes.join(","));
    found.ok_or_else(|| Error::new(ErrorCode::Unknown, message()))
}

/// `POST path?pool=<index>&by-id=true`, 200 or the lake's refusal.
async fn admin_post(
    lake: &Rustfs,
    keys: &Credentials,
    path: &str,
    index: u32,
    what: &str,
) -> Result<(), Error> {
    let base = lake.base(&lake.source);
    let index = index.to_string();
    let query = [("by-id", "true"), ("pool", index.as_str())];
    let answer = lake
        .send(keys, call(&base, "POST", path.into(), &query))
        .await;
    let (status, text) = answer.map_err(|e| Error::new(ErrorCode::Lake, format!("{what}: {e}")))?;
    if status == 200 {
        Ok(())
    } else {
        Err(refused(what, status, &text))
    }
}

/// A refusal of RustFS: a request it says is wrong for the pool now
/// (already out, the last active one, one running) is `409 conflict` with
/// its message, which names no key; anything else is the lake's.
fn refused(what: &str, status: u16, text: &str) -> Error {
    let code = code(text);
    let message = xml_message(text);
    let said = format!("{what}: HTTP {status} {code} {message}");
    let said = said.trim_end().to_string();
    match (status, code.as_str()) {
        (400, "InvalidArgument" | "InvalidRequest" | "OperationAborted") => {
            Error::new(ErrorCode::Conflict, said)
        }
        _ => Error::new(ErrorCode::Lake, said),
    }
}

/// An S3 error's `<Message>`, at most 300 characters.
fn xml_message(xml: &str) -> String {
    roxmltree::Document::parse(xml)
        .ok()
        .and_then(|doc| {
            let node = doc.descendants().find(|n| n.has_tag_name("Message"))?;
            node.text().map(|t| t.chars().take(300).collect())
        })
        .unwrap_or_default()
}

/// One pool of `pools/list`; a pool named by paths alone (a lake of one
/// node) is `node`'s.
pub(crate) fn read(pool: &Value, node: &str) -> Option<PoolState> {
    let index = u32::try_from(pool["id"].as_u64()?).ok()?;
    let (mut nodes, drives) = endpoints(pool["cmdline"].as_str().unwrap_or_default());
    if nodes.is_empty() {
        nodes.push(node.to_string());
    }
    let size = |name: &str| pool[name].as_u64().unwrap_or(0);
    let info = &pool["decommissionInfo"];
    let decommission = decommission_of(pool["decommissionStatus"].as_str(), info);
    let progress = info.is_object().then(|| DecommissionProgress {
        started_at: info["startTime"].as_str().map(str::to_string),
        objects_moved: info["objectsDecommissioned"].as_u64().unwrap_or(0),
        bytes_moved: info["bytesDecommissioned"].as_u64().unwrap_or(0),
        objects_failed: info["objectsDecommissionedFailed"].as_u64().unwrap_or(0),
        bytes_failed: info["bytesDecommissionedFailed"].as_u64().unwrap_or(0),
    });
    Some(PoolState {
        index,
        nodes,
        drives,
        total_bytes: size("totalSize"),
        free_bytes: size("currentSize"),
        used_bytes: size("usedSize"),
        decommission,
        progress,
    })
}

/// The decommission from RustFS's status word, else from its info's flags.
fn decommission_of(status: Option<&str>, info: &Value) -> Decommission {
    match status {
        Some("running") => Decommission::Running,
        Some("complete") => Decommission::Complete,
        Some("failed") => Decommission::Failed,
        Some("canceled") => Decommission::Canceled,
        Some("none") | None if !info.is_object() => Decommission::None,
        _ if info["complete"].as_bool() == Some(true) => Decommission::Complete,
        _ if info["failed"].as_bool() == Some(true) => Decommission::Failed,
        _ if info["canceled"].as_bool() == Some(true) => Decommission::Canceled,
        _ if info.is_object() => Decommission::Running,
        _ => Decommission::None,
    }
}

/// The hosts a pool's `cmdline` names, in order, and how many drives it
/// has: each word expanded (`{a...b}`, as many as it has), each URL's host
/// taken once. Words that are paths name no host.
pub(crate) fn endpoints(cmdline: &str) -> (Vec<String>, u32) {
    let mut hosts: Vec<String> = Vec::new();
    let mut drives = 0u32;
    for word in cmdline.split_whitespace() {
        for endpoint in expand(word) {
            drives = drives.saturating_add(1);
            if let Some(host) = host_of(&endpoint) {
                if !hosts.contains(&host) {
                    hosts.push(host);
                }
            }
        }
    }
    (hosts, drives)
}

/// `word` with its first `{a...b}` expanded, then the rest, in order; a
/// word with none is itself. At most 4096 results.
fn expand(word: &str) -> Vec<String> {
    let Some(open) = word.find('{') else {
        return vec![word.to_string()];
    };
    let Some(close) = word[open..].find('}').map(|c| open + c) else {
        return vec![word.to_string()];
    };
    let range = &word[open + 1..close];
    let Some((from, to)) = range.split_once("...") else {
        return vec![word.to_string()];
    };
    let (Ok(from), Ok(to)) = (from.parse::<u32>(), to.parse::<u32>()) else {
        return vec![word.to_string()];
    };
    let mut out = Vec::new();
    for n in from..=to {
        let one = format!("{}{n}{}", &word[..open], &word[close + 1..]);
        for e in expand(&one) {
            if out.len() >= 4096 {
                return out;
            }
            out.push(e);
        }
    }
    out
}

/// A URL's host, without its port; `None` for a path.
fn host_of(endpoint: &str) -> Option<String> {
    let (_, rest) = endpoint.split_once("://")?;
    let authority = rest.split('/').next().unwrap_or_default();
    let host = authority.rsplit_once(':').map_or(authority, |(h, _)| h);
    (!host.is_empty()).then(|| host.to_string())
}

#[cfg(test)]
#[path = "pools_tests.rs"]
mod tests;
