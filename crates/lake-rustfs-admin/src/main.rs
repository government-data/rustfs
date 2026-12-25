//! `lake-rustfs-admin`: the lake admin adapter (decision 0078, point 8),
//! one per lake, on the lake's machines next to its gate (point 9).
//!
//! Configuration, from the environment:
//!
//! - `QD_LAKE_ADMIN_ADDR`: where it listens (`0.0.0.0:9020`);
//! - `QD_LAKE_ADMIN_TLS_DIR`: the node agent's directory (`/run/qd-node`),
//!   with `ca.crt` and `machine.pem` (the certificate then the key), read
//!   again whenever they change; it presents them to RustFS's gate too;
//! - `QD_MACHINE_NAME`: its machine's name, as the replication reaches it
//!   (required);
//! - `QD_LAKE_ADMIN_LAKE_URL`: its RustFS, through the gate
//!   (`https://<QD_MACHINE_NAME>:9000`);
//! - `RUSTFS_ACCESS_KEY`, `RUSTFS_SECRET_KEY`: the lake's root keys; given,
//!   the adapter makes and keeps its own admin user from them
//!   (quality-sdk decision 0019, Open 1) and signs with it every call that
//!   brings no admin keys; not given, each call must bring them;
//! - `QD_LAKE_ADMIN_CHECK_ADDR`: the gate's check of the backups path
//!   (`0.0.0.0:9021`, plain HTTP on the lake's own network; `off` none):
//!   the installation's revoked certificates ([`lake_rustfs_admin::revoked`]),
//!   and on the same port the console's sign-in start, whose state cookie
//!   RustFS 1.1.0 drops ([`lake_rustfs_admin::oidc_state`]);
//! - `QD_LAKE_ADMIN_OIDC_UPSTREAM`: RustFS's TLS port for that
//!   (`rustfs:9000`, reached with the machine's certificate under
//!   `QD_MACHINE_NAME`, as the gate reaches it);
//! - `RUST_LOG`: the level (`info`). Lines are JSON; none holds a key, a
//!   secret, a policy or a body.
//!
//! It exits non-zero when it cannot listen or read its certificate.

use std::sync::Arc;

use lake_rustfs_admin::{serve, Certs, Rustfs};
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> std::process::ExitCode {
    tracing_subscriber::fmt()
        .json()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .init();
    let addr = std::env::var("QD_LAKE_ADMIN_ADDR").unwrap_or_else(|_| "0.0.0.0:9020".into());
    let dir = std::env::var("QD_LAKE_ADMIN_TLS_DIR").unwrap_or_else(|_| "/run/qd-node".into());
    let certs = Arc::new(Certs::from_dir(dir.clone()));
    if let Err(e) = certs.config() {
        tracing::error!(error = %e, "the adapter's certificate");
        return std::process::ExitCode::FAILURE;
    }
    let Some(node) = std::env::var("QD_MACHINE_NAME")
        .ok()
        .filter(|n| !n.is_empty())
    else {
        tracing::error!("QD_MACHINE_NAME is not set");
        return std::process::ExitCode::FAILURE;
    };
    let source = std::env::var("QD_LAKE_ADMIN_LAKE_URL")
        .unwrap_or_else(|_| format!("https://{node}:{}", lake_rustfs_admin::rustfs::GATE_PORT));
    let mut lake = Rustfs::new(&source, &node, certs.clone());
    if let Some(root) = root_keys() {
        lake = lake.with_root(root);
        tracing::info!("given the lake's root keys: the adapter keeps its own admin user");
    }
    let lake = Arc::new(lake);
    let tcp = match tokio::net::TcpListener::bind(&addr).await {
        Ok(tcp) => tcp,
        Err(e) => {
            tracing::error!(%addr, error = %e, "listening");
            return std::process::ExitCode::FAILURE;
        }
    };
    let check = std::env::var("QD_LAKE_ADMIN_CHECK_ADDR").unwrap_or_else(|_| "0.0.0.0:9021".into());
    if check != "off" {
        let Ok(check_addr) = check.parse::<std::net::SocketAddr>() else {
            tracing::error!(%check, "QD_LAKE_ADMIN_CHECK_ADDR is not address:port");
            return std::process::ExitCode::FAILURE;
        };
        let list_dir = std::path::PathBuf::from(&dir);
        let upstream = lake_rustfs_admin::oidc_state::Upstream {
            address: std::env::var("QD_LAKE_ADMIN_OIDC_UPSTREAM")
                .ok()
                .filter(|v| !v.is_empty())
                .unwrap_or_else(|| "rustfs:9000".into()),
            server_name: node.clone(),
            certs: certs.clone(),
        };
        let router = lake_rustfs_admin::revoked::router(list_dir)
            .merge(lake_rustfs_admin::oidc_state::router(upstream));
        tokio::spawn(async move {
            tracing::info!(addr = %check_addr, "serving the backups path's check and the console's sign-in start");
            let served = match tokio::net::TcpListener::bind(check_addr).await {
                Ok(tcp) => {
                    axum::serve(tcp, router)
                        .with_graceful_shutdown(stopped())
                        .await
                }
                Err(e) => Err(e),
            };
            if let Err(e) = served {
                tracing::error!(error = %e, "the backups path's check");
            }
        });
    }
    tracing::info!(%addr, "serving lake-admin/1");
    match serve(tcp, certs, lake, stopped()).await {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            tracing::error!(error = %e, "serving");
            std::process::ExitCode::FAILURE
        }
    }
}

/// The lake's root keys, when both are set and not empty.
fn root_keys() -> Option<contracts::lake_admin::Credentials> {
    let var = |name| std::env::var(name).ok().filter(|v: &String| !v.is_empty());
    Some(contracts::lake_admin::Credentials {
        access_key: var("RUSTFS_ACCESS_KEY")?,
        secret_key: var("RUSTFS_SECRET_KEY")?,
    })
}

/// `SIGTERM` (a container stopped) or `SIGINT`.
async fn stopped() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        if let Ok(mut term) = signal(SignalKind::terminate()) {
            tokio::select! {
                _ = term.recv() => {}
                _ = tokio::signal::ctrl_c() => {}
            }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}
