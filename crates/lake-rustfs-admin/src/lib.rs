//! The lake admin adapter of `lake-rustfs` (decision 0078, point 8): it
//! serves `lake-admin/1` to the core's server alone, with mTLS of the
//! installation's CA both ways, and keeps no state of its own (point 9).
//! Given the lake's root keys, it makes and keeps its own admin user from
//! them (quality-sdk decision 0019, Open 1), so the core need not send
//! admin keys; without them, each call carries the keys it needs. Built in the core's `crates/` until it moves to the module's
//! repository (step 15); never a dependency of `server`.

use std::sync::Arc;

use tokio::net::TcpListener;

pub mod credentials;
pub mod data_buckets;
pub mod file_events;
pub mod health;
pub mod lake_move;
pub mod layers;
pub mod move_wire;
pub mod oidc_state;
pub mod own_admin;
pub mod policy;
pub mod pool_reload;
pub mod pool_wire;
pub mod pools;
pub mod rebalance;
pub mod replication;
pub mod revoked;
pub mod routes;
pub mod rustfs;
pub mod store;
pub mod tls;
pub mod warehouse;

pub use rustfs::Rustfs;
pub use tls::Certs;

/// Serves `lake-admin/1` for `lake` on `tcp` until `shutdown` resolves.
pub async fn serve(
    tcp: TcpListener,
    certs: Arc<Certs>,
    lake: Arc<Rustfs>,
    shutdown: impl std::future::Future<Output = ()> + Send + 'static,
) -> std::io::Result<()> {
    let listener = tls::MtlsListener::new(tcp, certs)?;
    let app = routes::router(lake).into_make_service_with_connect_info::<tls::Peer>();
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown)
        .await
}
