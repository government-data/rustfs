//! The wire of a lake's pools and their decommission (`GET /pools/state`,
//! `POST /pools/decommission`, `POST /pools/decommission/cancel`), as the
//! core's `contracts::lake_admin` writes it from core decision 0108 on.
//! Named here until the pinned `contracts` has them: the same names and the
//! same JSON (`tests` below hold it).

use serde::{Deserialize, Serialize};

/// `GET`: [`PoolsState`].
pub const POOLS_STATE: &str = "/lake-admin/v1/pools/state";
/// `POST` with [`PoolRef`]: the pool's [`PoolState`] once asked.
pub const POOL_DECOMMISSION: &str = "/lake-admin/v1/pools/decommission";
/// `POST` with [`PoolRef`]: the pool's [`PoolState`], serving again.
pub const POOL_DECOMMISSION_CANCEL: &str = "/lake-admin/v1/pools/decommission/cancel";

/// `POST` with [`PoolsReload`]: [`PoolsReloaded`], one step towards it
/// (RustFS 1.1.0's pool maintenance and hot reload, core decision 0110).
pub const POOLS_RELOAD: &str = "/lake-admin/v1/pools/reload";

/// Every pool the lake must run, in order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PoolsReload {
    pub pools: Vec<PoolSpec>,
}

/// One pool as the core plans it: its nodes in order (one name with
/// consecutive numbers when several) and each node's drives.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PoolSpec {
    pub nodes: Vec<String>,
    pub drives: u32,
}

/// Where the lake stands after the step.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PoolsReloaded {
    pub state: ReloadState,
    /// Why it waits, in RustFS's words.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// `current`: it runs the pools asked; `waiting`: not yet (a node not
/// ready, a commit pending), ask again; `reloaded`: switched now.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReloadState {
    Current,
    Waiting,
    Reloaded,
}

/// Which pool: its nodes' names, in any order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PoolRef {
    pub nodes: Vec<String>,
}

/// Every pool the lake runs, in its order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PoolsState {
    pub pools: Vec<PoolState>,
}

/// One pool now.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PoolState {
    pub index: u32,
    pub nodes: Vec<String>,
    pub drives: u32,
    pub total_bytes: u64,
    pub free_bytes: u64,
    pub used_bytes: u64,
    pub decommission: Decommission,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub progress: Option<DecommissionProgress>,
}

/// A pool's decommission: none, under way, or how it ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Decommission {
    None,
    Running,
    Complete,
    Failed,
    Canceled,
}

/// What a decommission moved, and what it could not.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecommissionProgress {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at: Option<String>,
    pub objects_moved: u64,
    pub bytes_moved: u64,
    pub objects_failed: u64,
    pub bytes_failed: u64,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn the_wire_is_the_cores() {
        let state = PoolsState {
            pools: vec![PoolState {
                index: 1,
                nodes: vec!["lake-2".into()],
                drives: 4,
                total_bytes: 400,
                free_bytes: 300,
                used_bytes: 100,
                decommission: Decommission::Running,
                progress: Some(DecommissionProgress {
                    started_at: Some("2026-12-09T20:50:07Z".into()),
                    objects_moved: 28,
                    bytes_moved: 6604,
                    objects_failed: 0,
                    bytes_failed: 0,
                }),
            }],
        };
        let wire = json!({"pools": [{
            "index": 1, "nodes": ["lake-2"], "drives": 4,
            "total_bytes": 400, "free_bytes": 300, "used_bytes": 100,
            "decommission": "running",
            "progress": {"started_at": "2026-12-09T20:50:07Z", "objects_moved": 28,
                "bytes_moved": 6604, "objects_failed": 0, "bytes_failed": 0}}]});
        assert_eq!(serde_json::to_value(&state).unwrap(), wire);
        assert_eq!(serde_json::from_value::<PoolsState>(wire).unwrap(), state);
    }
}
