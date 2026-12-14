//! The lake's one-time move from one drive into pools (core decision 0110):
//! RustFS's site replication between this lake and the move's other side,
//! what each side holds, and the target settled once the replication is
//! removed. Verified with RustFS 1.0.7 (`tools/verify/rustfs_move.sh`):
//!
//! - RustFS's site replication client presents no client certificate, and
//!   every lake requires one: each side reaches the other through its own
//!   gate's `peer` entry point (`http://qd-move-source:9100`,
//!   `http://qd-move-target:9100`, compose/lake-gate.sh), which presents
//!   the machine's certificate to the other side's gate. RustFS knows
//!   itself among the sites by the address it was asked at, so the
//!   replication is asked of the source at its own site's address.
//! - The site replication copies every object, the hidden table metadata
//!   files included, versions, object lock and each object's retention,
//!   users and policies; not the table catalog, a bucket's default
//!   retention or its lifecycle. So the target is table-enabled, each table
//!   registered at the source's current metadata location, and the
//!   buckets' rules applied again ([`settle`]).
//! - The hidden table files (`.rustfs-table/…`) are listed on the target,
//!   not on the source: both sides' counts leave them out.
//!
//! No key, secret or signature is logged or answered.

use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::State;
use axum::http::HeaderMap;
use axum::Json;
use contracts::lake_admin::{Credentials, ErrorCode};
use serde_json::{json, Value};

use crate::move_wire::{MoveInventory, MoveKeys, MoveReplication, MoveSettle, MoveSettled};
use crate::routes::{admin, body, Error};
use crate::rustfs::{call, code, Call, Rustfs};

/// The site the source's RustFS is asked at, and names itself by.
pub const SOURCE_SITE: &str = "http://qd-move-source:9100";
/// The target's site, as the source reaches it through its gate.
pub const TARGET_SITE: &str = "http://qd-move-target:9100";
/// The prefix of RustFS's hidden table files, listed on one side only.
const HIDDEN: &str = ".rustfs-table/";

/// `GET /move/inventory`.
pub(crate) async fn inventory_route(
    State(lake): State<Arc<Rustfs>>,
    map: HeaderMap,
) -> Result<Json<MoveInventory>, Error> {
    let keys = admin(&lake, &map, "GET move/inventory").await?;
    inventory(&lake, &keys).await.map(Json)
}

/// `PUT /move/replication`: started, or already.
pub(crate) async fn start_route(
    State(lake): State<Arc<Rustfs>>,
    map: HeaderMap,
) -> Result<Json<MoveReplication>, Error> {
    let what = "PUT move/replication";
    admin(&lake, &map, what).await?;
    let root = root(&lake, what)?;
    start(&lake, &root).await.map(Json)
}

/// `DELETE /move/replication`: removed, or none.
pub(crate) async fn stop_route(
    State(lake): State<Arc<Rustfs>>,
    map: HeaderMap,
) -> Result<Json<MoveReplication>, Error> {
    let what = "DELETE move/replication";
    admin(&lake, &map, what).await?;
    let root = root(&lake, what)?;
    stop(&lake, &root).await.map(Json)
}

/// `POST /move/present`: the keys not here.
pub(crate) async fn present_route(
    State(lake): State<Arc<Rustfs>>,
    map: HeaderMap,
    bytes: Bytes,
) -> Result<Json<MoveKeys>, Error> {
    let what = "POST move/present";
    let asked: MoveKeys = body(&bytes, what)?;
    let keys = admin(&lake, &map, what).await?;
    missing(&lake, &keys, &asked).await.map(Json)
}

/// `POST /move/settle`.
pub(crate) async fn settle_route(
    State(lake): State<Arc<Rustfs>>,
    map: HeaderMap,
    bytes: Bytes,
) -> Result<Json<MoveSettled>, Error> {
    let what = "POST move/settle";
    let asked: MoveSettle = body(&bytes, what)?;
    let keys = admin(&lake, &map, what).await?;
    settle(&lake, &keys, &asked).await.map(Json)
}

fn root(lake: &Rustfs, what: &str) -> Result<Credentials, Error> {
    let own = lake
        .own
        .as_ref()
        .ok_or_else(|| Error::new(ErrorCode::Invalid, format!("{what}: no root keys")))?;
    Ok(own.root().clone())
}

fn failed(what: &str, e: String) -> Error {
    Error::new(ErrorCode::Lake, format!("{what}: {e}"))
}

fn refused(what: &str, status: u16, text: &str) -> Error {
    let code = code(text);
    let message = format!("{what}: HTTP {status} {code}")
        .trim_end()
        .to_string();
    let detail: String = message_of(text).chars().take(200).collect();
    Error::new(
        ErrorCode::Lake,
        format!("{message} {detail}").trim_end().to_string(),
    )
}

/// An S3 error's `<Message>`, or a JSON error's `message`.
fn message_of(text: &str) -> String {
    if let Ok(v) = serde_json::from_str::<Value>(text) {
        let m = v["error"]["message"].as_str().or(v["message"].as_str());
        return m.unwrap_or_default().to_string();
    }
    roxmltree::Document::parse(text)
        .ok()
        .and_then(|d| {
            let n = d.descendants().find(|n| n.has_tag_name("Message"))?;
            n.text().map(str::to_string)
        })
        .unwrap_or_default()
}

/// A signed call to this lake through its gate.
async fn ask(
    lake: &Rustfs,
    keys: &Credentials,
    c: Call<'_>,
    what: &str,
) -> Result<(u16, String), Error> {
    lake.send(keys, c).await.map_err(|e| failed(what, e))
}

pub(crate) async fn replicating(
    lake: &Rustfs,
    keys: &Credentials,
    base: &str,
) -> Result<bool, Error> {
    let what = "GET site-replication/info";
    let c = call(
        base,
        "GET",
        "/rustfs/admin/v3/site-replication/info".into(),
        &[],
    );
    let (status, text) = ask(lake, keys, c, what).await?;
    if status != 200 {
        return Err(refused(what, status, &text));
    }
    let info: Value = serde_json::from_str(&text).unwrap_or_default();
    Ok(info["enabled"].as_bool() == Some(true))
}

/// How long the site replication's add and remove may take: RustFS
/// answers once it has asked the other site, which makes every bucket, its
/// versioning and lock, and every user and policy there (on a pool of
/// machines of one vCPU, more than the client's 10 s: a cut add left the
/// sites joined and no bucket on the target).
const SITE_CALL: std::time::Duration = std::time::Duration::from_secs(180);

/// The site replication of this lake (the source) with the target,
/// started unless it runs. One that runs while one of this lake's buckets
/// is missing on a site was cut short (its add ended before RustFS made
/// the buckets there): it is removed and the step answers an error, so the
/// core takes it again and adds it anew.
pub async fn start(lake: &Rustfs, root: &Credentials) -> Result<MoveReplication, Error> {
    let what = "PUT move/replication";
    let base = lake.base(SOURCE_SITE);
    if replicating(lake, root, &base).await? {
        let missing = buckets_missing(lake, root, &base).await?;
        if missing.is_empty() {
            return Ok(MoveReplication { replicating: true });
        }
        tracing::warn!(
            buckets = %missing.join(","),
            "the site replication runs without these buckets on the target: removed, to be added again"
        );
        remove(lake, root, &base, what).await?;
        return Err(Error::new(
            ErrorCode::Lake,
            format!(
                "{what}: the site replication ran without {} on the target: removed, added again at the next step",
                missing.join(", ")
            ),
        ));
    }
    let site = |name: &str, url: &str| json!({"name": name, "endpoints": url, "accessKey": root.access_key, "secretKey": root.secret_key});
    let sites = json!([
        site("qd-lake-source", SOURCE_SITE),
        site("qd-lake-target", TARGET_SITE)
    ]);
    let mut c = call(
        &base,
        "PUT",
        "/rustfs/admin/v3/site-replication/add".into(),
        &[],
    );
    c.body = sites.to_string().into_bytes();
    c.timeout = Some(SITE_CALL);
    let (status, text) = ask(lake, root, c, what).await?;
    if status != 200 {
        return Err(refused(what, status, &text));
    }
    tracing::info!("the lake's site replication to the move's target started");
    Ok(MoveReplication { replicating: true })
}

/// This lake's buckets that a site of the replication lacks, by name.
async fn buckets_missing(
    lake: &Rustfs,
    keys: &Credentials,
    base: &str,
) -> Result<Vec<String>, Error> {
    let what = "GET site-replication/status";
    let c = call(
        base,
        "GET",
        "/rustfs/admin/v3/site-replication/status".into(),
        &[("buckets", "true")],
    );
    let (status, text) = ask(lake, keys, c, what).await?;
    if status != 200 {
        return Err(refused(what, status, &text));
    }
    let v: Value = serde_json::from_str(&text).unwrap_or_default();
    Ok(missing_buckets(&v))
}

/// Of a site replication status (`?buckets=true`), the buckets some site
/// does not have (`HasBucket` false), sorted.
pub(crate) fn missing_buckets(status: &Value) -> Vec<String> {
    let mut out: Vec<String> = status["BucketStats"]
        .as_object()
        .map(|buckets| {
            buckets
                .iter()
                .filter(|(_, sites)| {
                    sites.as_object().is_some_and(|s| {
                        s.values()
                            .any(|site| site["HasBucket"].as_bool() == Some(false))
                    })
                })
                .map(|(name, _)| name.clone())
                .collect()
        })
        .unwrap_or_default();
    out.sort();
    out
}

/// The site replication removed on every site.
async fn remove(lake: &Rustfs, root: &Credentials, base: &str, what: &str) -> Result<(), Error> {
    let mut c = call(
        base,
        "PUT",
        "/rustfs/admin/v3/site-replication/remove".into(),
        &[],
    );
    c.body = json!({"all": true}).to_string().into_bytes();
    c.timeout = Some(SITE_CALL);
    let (status, text) = ask(lake, root, c, what).await?;
    if status != 200 {
        return Err(refused(what, status, &text));
    }
    tracing::info!("the lake's site replication removed");
    Ok(())
}

/// The site replication removed on both sides, unless there is none.
pub async fn stop(lake: &Rustfs, root: &Credentials) -> Result<MoveReplication, Error> {
    let what = "DELETE move/replication";
    let base = lake.base(SOURCE_SITE);
    if replicating(lake, root, &base).await? {
        remove(lake, root, &base, what).await?;
    }
    Ok(MoveReplication { replicating: false })
}

/// Of `asked`, the keys this lake does not hold.
pub async fn missing(
    lake: &Rustfs,
    keys: &Credentials,
    asked: &MoveKeys,
) -> Result<MoveKeys, Error> {
    let what = "POST move/present";
    if asked.keys.len() > 10_000 {
        return Err(Error::new(
            ErrorCode::Invalid,
            format!("{what}: more than 10000 keys"),
        ));
    }
    let base = lake.base(&lake.source);
    let mut out = MoveKeys::default();
    for key in &asked.keys {
        if key.split('/').any(|p| p == ".." || p.is_empty()) || key.contains(['?', '#']) {
            return Err(Error::new(
                ErrorCode::Invalid,
                format!("{what}: a key is not one"),
            ));
        }
        let (status, _) = ask(
            lake,
            keys,
            call(&base, "HEAD", format!("/{key}"), &[]),
            what,
        )
        .await?;
        if status != 200 {
            out.keys.push(key.clone());
        }
    }
    Ok(out)
}

#[path = "lake_move_inventory.rs"]
mod inventory_impl;
pub use inventory_impl::inventory;
#[path = "lake_move_settle.rs"]
mod settle_impl;
pub use settle_impl::settle;

#[cfg(test)]
#[path = "lake_move_tests.rs"]
mod tests;
