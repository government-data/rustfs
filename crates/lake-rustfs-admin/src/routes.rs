//! `lake-admin/1`'s routes (decision 0078): the caller check, `GET /about`,
//! `GET /health`, `PUT /warehouses/{name}`, its replication (`PUT`, and
//! `GET` with what waits and what failed), `POST
//! /policies/session`, `PUT /credentials/{query-engine,sts-issuer}` and the error
//! shape, and a module's stores (`PUT /stores/{bucket}`, `PUT
//! /credentials/store`, quality-sdk decision 0019). The lake's admin keys
//! come in their header (`contracts::lake_admin::headers`), held for that
//! call alone, or are the adapter's own admin user's when the header did
//! not come; none is logged. The lake's pools and their decommission are
//! [`crate::pools`]'s (core decision 0108). The other operations (the
//! managed policies, the other kinds of credentials, a pool's layout)
//! answer `404 unknown` until their steps.

use std::sync::Arc;

use axum::body::Body;
use axum::body::Bytes;
use axum::extract::{ConnectInfo, Path, Request, State};
use axum::http::{HeaderMap, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use contracts::lake_admin::{
    self as wire, headers, CredentialKind, Credentials, CredentialsRequest, ErrorBody, ErrorCode,
};
use contracts::LakeGrant;

use crate::rustfs::Rustfs;
use crate::tls::Peer;
use crate::{
    credentials, data_buckets, health, lake_move, move_wire, own_admin, policy, pool_wire, pools,
    rebalance, replication, store, warehouse,
};

/// The replica's root keys, for `PUT /warehouses/{name}/replication`
/// (core decision 0078, amendment of 2026-12-01): the adapter derives the
/// replica's own admin user from them ([`own_admin::derive`]) and keeps
/// nothing. Its value is as [`headers::encode`] writes it. Named here until
/// the pinned `contracts` has `headers::REPLICA_ROOT_KEYS`.
pub const REPLICA_ROOT_KEYS: &str = "x-lake-replica-root-keys";

/// The only role whose certificate is answered: the core server's (0066).
pub const CALLER_ROLE: &str = "app";

/// The implementation's name, as `GET /about` gives it.
pub const IMPLEMENTATION: &str = "lake-rustfs";

/// Every route of the adapter for the lake `lake`, behind the caller check.
pub fn router(lake: Arc<Rustfs>) -> Router {
    file_events(Router::new())
        .route(&wire::paths::about(), get(about))
        .route(&wire::paths::health(), get(lake_health).fallback(unserved))
        .route(
            &wire::paths::warehouse("{name}"),
            put(ensure_warehouse).fallback(unserved),
        )
        .route(
            &wire::paths::replication("{name}"),
            put(replicate).get(replication).fallback(unserved),
        )
        .route(&wire::paths::session_policy(), post(session_policy))
        .route(
            &wire::paths::store_credentials(),
            put(ensure_store_user).fallback(unserved),
        )
        .route(
            &format!("{}/credentials/{{kind}}", wire::BASE),
            put(ensure_credentials).fallback(unserved),
        )
        .route(
            &wire::paths::store("{bucket}"),
            put(ensure_store).fallback(unserved),
        )
        .route(&wire::buckets_path(), get(buckets).fallback(unserved))
        .route(
            &wire::bucket_path("{name}"),
            put(make_bucket).fallback(unserved),
        )
        .route(
            &wire::data_buckets_path(),
            put(set_data_buckets).fallback(unserved),
        )
        .route(
            &wire::layers_path("{name}"),
            put(crate::layers::apply_route)
                .delete(crate::layers::remove_route)
                .fallback(unserved),
        )
        .route(
            &wire::layers_tables_path("{name}"),
            get(crate::layers::tables_route).fallback(unserved),
        )
        .route(
            pool_wire::POOLS_STATE,
            get(pools::state_route).fallback(unserved),
        )
        .route(
            pool_wire::POOL_DECOMMISSION,
            post(pools::decommission_route).fallback(unserved),
        )
        .route(
            pool_wire::POOL_DECOMMISSION_CANCEL,
            post(pools::cancel_route).fallback(unserved),
        )
        .route(
            pool_wire::POOLS_RELOAD,
            post(crate::pool_reload::reload_route).fallback(unserved),
        )
        .route(
            move_wire::MOVE_INVENTORY,
            get(lake_move::inventory_route).fallback(unserved),
        )
        .route(
            move_wire::MOVE_REPLICATION,
            put(lake_move::start_route)
                .merge(delete(lake_move::stop_route))
                .fallback(unserved),
        )
        .route(
            move_wire::MOVE_PRESENT,
            post(lake_move::present_route).fallback(unserved),
        )
        .route(
            move_wire::MOVE_SETTLE,
            post(lake_move::settle_route).fallback(unserved),
        )
        .route(
            move_wire::REBALANCE_START,
            post(rebalance::start_route).fallback(unserved),
        )
        .route(
            move_wire::REBALANCE_STATUS,
            get(rebalance::status_route).fallback(unserved),
        )
        .route(
            move_wire::REBALANCE_STOP,
            post(rebalance::stop_route).fallback(unserved),
        )
        .fallback(unserved)
        .layer(middleware::from_fn(caller_check))
        .with_state(lake)
}

/// A files source's events (quality decision 0114, amendment of
/// 2026-12-24): the lake's webhook target and a bucket's rules.
fn file_events(r: Router<Arc<Rustfs>>) -> Router<Arc<Rustfs>> {
    r.route(
        crate::file_events::TARGET_PATH,
        put(crate::file_events::put_target_route)
            .delete(crate::file_events::delete_target_route)
            .fallback(unserved),
    )
    .route(
        crate::file_events::BUCKET_PATH,
        put(crate::file_events::put_bucket_route).fallback(unserved),
    )
}

async fn about() -> Json<wire::About> {
    Json(wire::About {
        protocols: vec![wire::PROTOCOL.into()],
        implementation: IMPLEMENTATION.into(),
        version: env!("CARGO_PKG_VERSION").into(),
    })
}

/// The keys in `header`, if it came; a value that is not keys is `400`.
fn keys(map: &HeaderMap, header: &str, what: &str) -> Result<Option<Credentials>, Error> {
    let Some(value) = map.get(header) else {
        return Ok(None);
    };
    let keys = value.to_str().ok().and_then(headers::decode);
    let invalid = || Error::new(ErrorCode::Invalid, format!("{what}: {header} is not keys"));
    keys.map(Some).ok_or_else(invalid)
}

/// The keys in `header`, which the operation needs.
fn needed(map: &HeaderMap, header: &str, what: &str) -> Result<Credentials, Error> {
    let missing = || Error::new(ErrorCode::Invalid, format!("{what}: no {header}"));
    keys(map, header, what)?.ok_or_else(missing)
}

/// The lake's admin keys: those in their header if it came, else the
/// adapter's own admin user's (made on first use), else `400`.
pub(crate) async fn admin(
    lake: &Rustfs,
    map: &HeaderMap,
    what: &str,
) -> Result<Credentials, Error> {
    if let Some(keys) = keys(map, headers::ADMIN_KEYS, what)? {
        return Ok(keys);
    }
    let Some(own) = &lake.own else {
        let message = format!("{what}: no {}", headers::ADMIN_KEYS);
        return Err(Error::new(ErrorCode::Invalid, message));
    };
    own.ensured(lake).await.map_err(|failed| {
        let message = format!("{what}: own admin user: {}: {}", failed.step, failed.detail);
        Error::new(not_serving_or_lake(&failed.detail), message)
    })
}

/// `unavailable` when RustFS does not serve yet (no answer, or the gate's
/// 502/503/504: on a DRBD lake RustFS waits until its machine holds the
/// lake, a minute or two after the machine is approved), so the core and
/// the agent ask again; `lake` for any answer RustFS itself gave.
pub(crate) fn not_serving_or_lake(detail: &str) -> ErrorCode {
    let status = detail
        .strip_prefix("HTTP ")
        .and_then(|rest| rest.split_whitespace().next())
        .and_then(|s| s.parse::<u16>().ok());
    match status {
        None | Some(502..=504) => ErrorCode::Unavailable,
        Some(_) => ErrorCode::Lake,
    }
}

/// A warehouse's name as a bucket's: 3 to 63 of `a-z`, `0-9`, `-`, `.`.
fn checked(name: &str, what: &str) -> Result<(), Error> {
    let fits = (3..=63).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.');
    if fits {
        Ok(())
    } else {
        Err(Error::new(
            ErrorCode::Invalid,
            format!("{what}: not a warehouse's name"),
        ))
    }
}

pub(crate) fn body<T: serde::de::DeserializeOwned>(bytes: &Bytes, what: &str) -> Result<T, Error> {
    serde_json::from_slice(bytes)
        .map_err(|e| Error::new(ErrorCode::Invalid, format!("{what}: {e}")))
}

/// The lake's health, with the admin keys if they came.
async fn lake_health(
    State(lake): State<Arc<Rustfs>>,
    map: HeaderMap,
) -> Result<Json<wire::Health>, Error> {
    let what = "GET health";
    let keys = match keys(&map, headers::ADMIN_KEYS, what)? {
        Some(keys) => Some(keys),
        None if lake.own.is_some() => admin(&lake, &map, what).await.ok(),
        None => None,
    };
    health::health(&lake, keys.as_ref()).await.map(Json)
}

/// The warehouse made unless it is there: `201` made, else `200`.
async fn ensure_warehouse(
    State(lake): State<Arc<Rustfs>>,
    Path(name): Path<String>,
    map: HeaderMap,
    bytes: Bytes,
) -> Result<Response, Error> {
    let what = format!("PUT warehouses/{name}");
    checked(&name, &what)?;
    let _: wire::RetentionRules = body(&bytes, &what)?;
    let keys = admin(&lake, &map, &what).await?;
    let outcome = warehouse::ensure(&lake, &name, &keys).await;
    let status = match outcome {
        wire::WarehouseOutcome::Made => StatusCode::CREATED,
        _ => StatusCode::OK,
    };
    Ok((status, Json(outcome)).into_response())
}

/// The warehouse replicated into the replica, with both lakes' keys.
async fn replicate(
    State(lake): State<Arc<Rustfs>>,
    Path(name): Path<String>,
    map: HeaderMap,
    bytes: Bytes,
) -> Result<Json<wire::ReplicationState>, Error> {
    let what = format!("PUT warehouses/{name}/replication");
    checked(&name, &what)?;
    let target: wire::ReplicaTarget = body(&bytes, &what)?;
    let source = admin(&lake, &map, &what).await?;
    let replica = replica_admin(&map, &what)?;
    let outcome = replication::configure(&lake, &name, &target, &source, &replica).await;
    let unknown = || Error::new(ErrorCode::Unknown, format!("{what}: no such warehouse"));
    outcome.state().map(Json).ok_or_else(unknown)
}

/// The replica's admin keys: those in their header if it came, else its own
/// admin user's, derived from the replica's root keys in theirs, else `400`.
fn replica_admin(map: &HeaderMap, what: &str) -> Result<Credentials, Error> {
    if let Some(keys) = keys(map, headers::REPLICA_KEYS, what)? {
        return Ok(keys);
    }
    let root = needed(map, REPLICA_ROOT_KEYS, what)?;
    Ok(own_admin::derive(&root))
}

/// How far behind the warehouse's replication is; changes nothing.
async fn replication(
    State(lake): State<Arc<Rustfs>>,
    Path(name): Path<String>,
    map: HeaderMap,
) -> Result<Json<wire::ReplicationSync>, Error> {
    let what = format!("GET warehouses/{name}/replication");
    checked(&name, &what)?;
    let keys = admin(&lake, &map, &what).await?;
    let sync = replication::sync(&lake, &name, &keys).await;
    let lake_error = |e: String| Error::new(ErrorCode::Lake, format!("{what}: {e}"));
    let unknown = || Error::new(ErrorCode::Unknown, format!("{what}: no such warehouse"));
    sync.map_err(lake_error)?.map(Json).ok_or_else(unknown)
}

/// A grant in RustFS's dialect; changes nothing. The policy is answered,
/// never logged.
async fn session_policy(body: Bytes) -> Result<Json<wire::SessionPolicy>, Error> {
    let what = "POST policies/session";
    let grant: LakeGrant = serde_json::from_slice(&body)
        .map_err(|e| Error::new(ErrorCode::Invalid, format!("{what}: not a grant: {e}")))?;
    let policy = policy::session_policy(&grant).map_err(|e| {
        let message = format!("{what} on {}: {}", grant.warehouse, e.0);
        Error::new(ErrorCode::Invalid, message)
    })?;
    Ok(Json(wire::SessionPolicy { policy }))
}

/// A lake user of `kind` made with the keys given (`held`), or updated to
/// them, and those keys answered; never new ones. Served for
/// `query-engine` and `sts-issuer`; another kind is `404 unknown`. The admin keys come in
/// their header, or as `with` when it is absent. No body is logged.
async fn ensure_credentials(
    State(lake): State<Arc<Rustfs>>,
    Path(kind): Path<String>,
    map: HeaderMap,
    bytes: Bytes,
) -> Result<Json<Credentials>, Error> {
    let what = format!("PUT credentials/{kind}");
    let served = serde_json::from_value::<CredentialKind>(serde_json::Value::String(kind.clone()));
    let Some(user) = served.ok().and_then(credentials::served) else {
        let message = format!("{what}: not a kind of credentials this lake serves");
        return Err(Error::new(ErrorCode::Unknown, message));
    };
    let request: CredentialsRequest = body(&bytes, &what)?;
    let admin = match (
        keys(&map, headers::ADMIN_KEYS, &what)?,
        request.with.clone(),
    ) {
        (Some(admin), _) | (None, Some(admin)) => admin,
        (None, None) => admin(&lake, &map, &what).await?,
    };
    let given = request.held.ok_or_else(|| {
        let message = format!("{what}: its keys are given, and `held` did not come");
        Error::new(ErrorCode::Invalid, message)
    })?;
    if let Some(why) = credentials::refused(&given, &admin) {
        return Err(Error::new(ErrorCode::Invalid, format!("{what}: {why}")));
    }
    let made = credentials::ensure(&lake, user, &admin, &given).await;
    made.map_err(|failed| {
        let message = format!("{what}: {}: {}", failed.step, failed.detail);
        Error::new(ErrorCode::Lake, message)
    })?;
    Ok(Json(given))
}

/// A module's store made unless it is there: `201` made, else `200`.
async fn ensure_store(
    State(lake): State<Arc<Rustfs>>,
    Path(bucket): Path<String>,
    map: HeaderMap,
    bytes: Bytes,
) -> Result<Response, Error> {
    let what = format!("PUT stores/{bucket}");
    store_checked(&bucket, &what)?;
    let _: wire::StoreRules = body(&bytes, &what)?;
    let keys = admin(&lake, &map, &what).await?;
    let outcome = store::ensure(&lake, &bucket, &keys).await;
    let status = match outcome {
        wire::StoreOutcome::Made => StatusCode::CREATED,
        _ => StatusCode::OK,
    };
    Ok((status, Json(outcome)).into_response())
}

/// A store's user made with the keys given, or set again to them, and
/// those keys answered. No body is logged.
async fn ensure_store_user(
    State(lake): State<Arc<Rustfs>>,
    map: HeaderMap,
    bytes: Bytes,
) -> Result<Json<Credentials>, Error> {
    let what = "PUT credentials/store".to_string();
    let request: wire::StoreCredentialsRequest = body(&bytes, &what)?;
    let what = format!("{what} of {}", request.bucket);
    store_checked(&request.bucket, &what)?;
    let admin = admin(&lake, &map, &what).await?;
    if let Some(why) = credentials::refused(&request.held, &admin) {
        return Err(Error::new(ErrorCode::Invalid, format!("{what}: {why}")));
    }
    let made = store::ensure_user(&lake, &request.bucket, &admin, &request.held).await;
    made.map_err(|failed| {
        let message = format!("{what}: {}: {}", failed.step, failed.detail);
        Error::new(ErrorCode::Lake, message)
    })?;
    Ok(Json(request.held))
}

/// Every bucket of the lake, a bucket's lifecycle with it when it is not
/// internal; changes nothing.
async fn buckets(
    State(lake): State<Arc<Rustfs>>,
    map: HeaderMap,
) -> Result<Json<wire::Buckets>, Error> {
    let what = "GET buckets";
    let keys = admin(&lake, &map, what).await?;
    data_buckets::list(&lake, &keys)
        .await
        .map(Json)
        .map_err(|e| Error::new(not_serving_or_lake(&e), format!("{what}: {e}")))
}

/// A bucket made unless it is there (a data bucket's, never an internal
/// one): `201` made, else `200`.
async fn make_bucket(
    State(lake): State<Arc<Rustfs>>,
    Path(name): Path<String>,
    map: HeaderMap,
) -> Result<Response, Error> {
    let what = format!("PUT buckets/{name}");
    if !data_buckets::may_be_data(&name) {
        let message = format!("{what}: not a bucket that may hold data");
        return Err(Error::new(ErrorCode::Invalid, message));
    }
    let keys = admin(&lake, &map, &what).await?;
    let made = data_buckets::make(&lake, &name, &keys)
        .await
        .map_err(|e| Error::new(not_serving_or_lake(&e), format!("{what}: {e}")))?;
    let status = if made {
        StatusCode::CREATED
    } else {
        StatusCode::OK
    };
    Ok((status, Json(wire::BucketMade { made })).into_response())
}

/// The data buckets the STS issuer's ceiling reads, written again; an
/// internal bucket asked is refused, nothing changed.
async fn set_data_buckets(
    State(lake): State<Arc<Rustfs>>,
    map: HeaderMap,
    bytes: Bytes,
) -> Result<Json<wire::DataBuckets>, Error> {
    let what = "PUT data-buckets";
    let asked: wire::DataBuckets = body(&bytes, what)?;
    if let Some(bad) = asked.buckets.iter().find(|b| !data_buckets::may_be_data(b)) {
        let message = format!("{what}: {bad} may not hold data");
        return Err(Error::new(ErrorCode::Invalid, message));
    }
    if let Some(bad) = asked
        .layers
        .iter()
        .find(|b| !crate::layers::may_hold_layers(b) || !asked.buckets.contains(b))
    {
        let message = format!("{what}: {bad} may not hold layers");
        return Err(Error::new(ErrorCode::Invalid, message));
    }
    let keys = admin(&lake, &map, what).await?;
    data_buckets::apply(&lake, &asked.buckets, &asked.layers, &keys)
        .await
        .map_err(|failed| {
            let message = format!("{what}: {}: {}", failed.step, failed.detail);
            Error::new(not_serving_or_lake(&failed.detail), message)
        })?;
    tracing::info!(
        buckets = asked.buckets.len(),
        layers = asked.layers.len(),
        "the STS issuer reads the data buckets"
    );
    Ok(Json(asked))
}

fn store_checked(bucket: &str, what: &str) -> Result<(), Error> {
    if store::is_store(bucket) {
        Ok(())
    } else {
        Err(Error::new(
            ErrorCode::Invalid,
            format!("{what}: not a store's bucket"),
        ))
    }
}

async fn unserved(method: Method, request: Request<Body>) -> Error {
    let path = request.uri().path();
    Error::new(ErrorCode::Unknown, format!("{method} {path}: not served"))
}

/// Refuses any caller but the core server, then logs what was answered:
/// the operation, its status and code, never a body.
async fn caller_check(
    ConnectInfo(peer): ConnectInfo<Peer>,
    request: Request<Body>,
    next: Next,
) -> Response {
    let operation = format!("{} {}", request.method(), request.uri().path());
    let response = if peer.revoked {
        let message = format!("{operation}: a revoked certificate");
        Error::new(ErrorCode::Refused, message).into_response()
    } else if peer.role.as_deref() == Some(CALLER_ROLE) {
        next.run(request).await
    } else {
        let message = format!("{operation}: not the core server's certificate");
        Error::new(ErrorCode::Refused, message).into_response()
    };
    let status = response.status().as_u16();
    match code_of(status) {
        Some(code) => {
            tracing::warn!(%operation, status, code = ?code, role = ?peer.role, "answered")
        }
        None => tracing::info!(%operation, status, "answered"),
    }
    response
}

fn code_of(status: u16) -> Option<ErrorCode> {
    [
        ErrorCode::Invalid,
        ErrorCode::Refused,
        ErrorCode::Unknown,
        ErrorCode::Conflict,
        ErrorCode::Lake,
        ErrorCode::Unavailable,
    ]
    .into_iter()
    .find(|c| c.status() == status)
}

/// A non-2xx answer in the protocol's shape. Its message names the
/// operation and the warehouse or pool, never a key or a policy.
#[derive(Debug)]
pub struct Error(ErrorBody);

impl Error {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self(ErrorBody::new(code, message))
    }
}

impl IntoResponse for Error {
    fn into_response(self) -> Response {
        let status =
            StatusCode::from_u16(self.0.code.status()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        (status, Json(self.0)).into_response()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_lake_not_serving_yet_is_unavailable_and_its_own_answers_are_the_lakes() {
        for detail in [
            "HTTP 502",
            "HTTP 503 ServiceUnavailable",
            "HTTP 504",
            "error sending request: connection refused",
        ] {
            assert_eq!(
                not_serving_or_lake(detail),
                ErrorCode::Unavailable,
                "{detail}"
            );
        }
        for detail in [
            "HTTP 403 AccessDenied",
            "HTTP 400 InvalidArgument",
            "HTTP 500",
        ] {
            assert_eq!(not_serving_or_lake(detail), ErrorCode::Lake, "{detail}");
        }
    }
}
