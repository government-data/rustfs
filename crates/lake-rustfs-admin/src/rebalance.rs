//! A rebalance across the lake's pools (core decision 0110): RustFS's admin
//! `rebalance/start|status|stop`, signed with the adapter's admin keys.
//! Verified with RustFS 1.0.7 (`tools/verify/rustfs_expand.sh`): the
//! status answers `404 NoSuchResource` until a first start; a start moves
//! objects from the pools above the lake's mean free share until each
//! reaches it, with no error to clients; a stop leaves what moved where it
//! went. A start on pools already even still moves a few objects back and
//! forth: the core asks only above its threshold. Again with RustFS 1.1.0
//! (the same script): completed with no client error; RustFS refuses a
//! start (409) while its pool maintenance is open (a pool reload).

use std::sync::Arc;

use axum::extract::State;
use axum::http::HeaderMap;
use axum::Json;
use contracts::lake_admin::{Credentials, ErrorCode};
use serde_json::Value;

use crate::move_wire::{Rebalance, RebalancePool};
use crate::routes::{admin, Error};
use crate::rustfs::{call, code, Rustfs};

const START: &str = "/rustfs/admin/v3/rebalance/start";
const STATUS: &str = "/rustfs/admin/v3/rebalance/status";
const STOP: &str = "/rustfs/admin/v3/rebalance/stop";

/// `POST /rebalance/start`.
pub(crate) async fn start_route(
    State(lake): State<Arc<Rustfs>>,
    map: HeaderMap,
) -> Result<Json<Rebalance>, Error> {
    let what = "POST rebalance/start";
    let keys = admin(&lake, &map, what).await?;
    post(&lake, &keys, START, what).await?;
    tracing::info!("a rebalance of the lake's pools started");
    status(&lake, &keys).await.map(Json)
}

/// `GET /rebalance/status`.
pub(crate) async fn status_route(
    State(lake): State<Arc<Rustfs>>,
    map: HeaderMap,
) -> Result<Json<Rebalance>, Error> {
    let keys = admin(&lake, &map, "GET rebalance/status").await?;
    status(&lake, &keys).await.map(Json)
}

/// `POST /rebalance/stop`.
pub(crate) async fn stop_route(
    State(lake): State<Arc<Rustfs>>,
    map: HeaderMap,
) -> Result<Json<Rebalance>, Error> {
    let what = "POST rebalance/stop";
    let keys = admin(&lake, &map, what).await?;
    let now = status(&lake, &keys).await?;
    if now.running {
        post(&lake, &keys, STOP, what).await?;
        tracing::info!("the rebalance of the lake's pools asked to stop");
    }
    status(&lake, &keys).await.map(Json)
}

async fn post(lake: &Rustfs, keys: &Credentials, path: &str, what: &str) -> Result<(), Error> {
    let base = lake.base(&lake.source);
    let answer = lake.send(keys, call(&base, "POST", path.into(), &[])).await;
    let (status, text) = answer.map_err(|e| Error::new(ErrorCode::Lake, format!("{what}: {e}")))?;
    if status == 200 {
        return Ok(());
    }
    let code = code(&text);
    let said = format!("{what}: HTTP {status} {code}")
        .trim_end()
        .to_string();
    // RustFS refuses a start while one runs or a pool decommissions.
    let kind = if status == 400 || status == 409 {
        ErrorCode::Conflict
    } else {
        ErrorCode::Lake
    };
    Err(Error::new(kind, said))
}

/// The rebalance as it stands.
pub async fn status(lake: &Rustfs, keys: &Credentials) -> Result<Rebalance, Error> {
    let what = "GET rebalance/status";
    let base = lake.base(&lake.source);
    let answer = lake
        .send(keys, call(&base, "GET", STATUS.into(), &[]))
        .await;
    let (status, text) = answer.map_err(|e| Error::new(ErrorCode::Lake, format!("{what}: {e}")))?;
    if status == 404 {
        return Ok(Rebalance::default());
    }
    if status != 200 {
        let said = format!("{what}: HTTP {status} {}", code(&text));
        return Err(Error::new(ErrorCode::Lake, said.trim_end().to_string()));
    }
    let v: Value = serde_json::from_str(&text)
        .map_err(|_| Error::new(ErrorCode::Lake, format!("{what}: not JSON")))?;
    Ok(read(&v))
}

/// RustFS's status read: a pool `Started` and not stopping runs.
pub(crate) fn read(v: &Value) -> Rebalance {
    let pools: Vec<RebalancePool> = v["pools"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|p| RebalancePool {
            index: u32::try_from(p["id"].as_u64().unwrap_or(0)).unwrap_or(0),
            status: p["status"].as_str().unwrap_or("None").to_string(),
            used: p["used"].as_f64().unwrap_or(0.0),
            objects_moved: p["progress"]["objects"].as_u64().unwrap_or(0),
            bytes_moved: p["progress"]["bytes"].as_u64().unwrap_or(0),
        })
        .collect();
    let running = v["pools"].as_array().into_iter().flatten().any(|p| {
        p["status"]
            .as_str()
            .is_some_and(|s| s.eq_ignore_ascii_case("started"))
            && p["stopping"].as_bool() != Some(true)
    });
    Rebalance {
        started: true,
        running,
        pools,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn rustfs_status_is_read() {
        let v = json!({"id": "x", "pools": [
            {"id": 0, "status": "Completed", "stopping": false, "used": 0.47,
             "progress": {"objects": 55, "versions": 55, "bytes": 115343360}},
            {"id": 1, "status": "None", "stopping": false, "used": 0.48, "progress": null}]});
        let r = read(&v);
        assert!(r.started && !r.running);
        assert_eq!(r.pools[0].objects_moved, 55);
        assert_eq!(r.pools[1].status, "None");
        let v = json!({"pools": [{"id": 0, "status": "Started", "stopping": false, "used": 0.6}]});
        assert!(read(&v).running);
        let v = json!({"pools": [{"id": 0, "status": "Started", "stopping": true, "used": 0.6}]});
        assert!(!read(&v).running);
    }
}
