//! The move's target settled (core decision 0110): the source's buckets'
//! rules the site replication does not carry (a default retention, a
//! lifecycle; versioning when it is missing) applied again, the warehouse
//! table-enabled and each table registered at the source's current
//! metadata location. Run again, it changes nothing. The core asks the
//! same of the pools left after a pool leaves the lake of pools: RustFS
//! keeps a table bucket's catalog in a hidden prefix a decommission does
//! not move (`tools/verify/rustfs_expand.sh`).

use std::collections::BTreeSet;

use contracts::lake_admin::Credentials;
use serde_json::{json, Value};

use super::{ask, failed, refused};
use crate::move_wire::{BucketInventory, MoveSettle, MoveSettled, TableLocation};
use crate::replication::{put_xml, versioning_xml};
use crate::routes::Error;
use crate::rustfs::{call, Rustfs};

/// `what` settled on this lake (the move's target).
pub async fn settle(
    lake: &Rustfs,
    keys: &Credentials,
    what: &MoveSettle,
) -> Result<MoveSettled, Error> {
    let mut out = MoveSettled::default();
    for bucket in &what.buckets {
        rules(lake, keys, bucket, &mut out).await?;
    }
    let warehouses: BTreeSet<&str> = what.tables.iter().map(|t| t.warehouse.as_str()).collect();
    for w in warehouses {
        enable(lake, keys, w).await?;
    }
    let mut namespaces = BTreeSet::new();
    for t in &what.tables {
        if namespaces.insert((t.warehouse.clone(), t.namespace.clone())) {
            namespace(lake, keys, t).await?;
        }
        match register(lake, keys, t).await? {
            Ok(()) => out.registered += 1,
            Err(why) => out
                .failed
                .push(format!("{}.{}: {why}", t.namespace, t.name)),
        }
    }
    tracing::info!(
        registered = out.registered,
        failed = out.failed.len(),
        applied = out.applied.len(),
        "the move's target settled"
    );
    Ok(out)
}

/// Whitespace left out, for comparing two rules.
fn squeezed(s: &str) -> String {
    s.split_whitespace().collect()
}

async fn rules(
    lake: &Rustfs,
    keys: &Credentials,
    bucket: &BucketInventory,
    out: &mut MoveSettled,
) -> Result<(), Error> {
    let base = lake.base(&lake.source);
    let path = format!("/{}", bucket.name);
    let now = |sub: &'static str| {
        let what = format!("POST move/settle {}?{sub}", bucket.name);
        let c = call(&base, "GET", path.clone(), &[(sub, "")]);
        async move {
            let (status, text) = ask(lake, keys, c, &what).await?;
            Ok::<_, Error>((status == 200).then_some(text))
        }
    };
    if bucket.versioning {
        let here = now("versioning").await?;
        if !here.is_some_and(|v| v.contains("<Status>Enabled</Status>")) {
            put(
                lake,
                keys,
                &base,
                &path,
                "versioning",
                versioning_xml(),
                out,
            )
            .await?;
        }
    }
    let lock = bucket.lock.as_ref().filter(|l| l.contains("<Rule>"));
    if let Some(lock) = lock {
        let here = now("object-lock").await?;
        if here.as_deref().map(squeezed) != Some(squeezed(lock)) {
            put(lake, keys, &base, &path, "object-lock", lock.clone(), out).await?;
        }
    }
    if let Some(lifecycle) = &bucket.lifecycle {
        let here = now("lifecycle").await?;
        if here.as_deref().map(squeezed) != Some(squeezed(lifecycle)) {
            put(
                lake,
                keys,
                &base,
                &path,
                "lifecycle",
                lifecycle.clone(),
                out,
            )
            .await?;
        }
    }
    Ok(())
}

async fn put(
    lake: &Rustfs,
    keys: &Credentials,
    base: &str,
    path: &str,
    sub: &'static str,
    xml: String,
    out: &mut MoveSettled,
) -> Result<(), Error> {
    let what = format!("POST move/settle {path}?{sub}");
    let (status, text) = ask(lake, keys, put_xml(base, path, sub, xml), &what).await?;
    if status != 200 && status != 204 {
        return Err(refused(&what, status, &text));
    }
    out.applied
        .push(format!("{} {sub}", path.trim_start_matches('/')));
    Ok(())
}

async fn enable(lake: &Rustfs, keys: &Credentials, warehouse: &str) -> Result<(), Error> {
    let what = format!("POST move/settle {warehouse} tables");
    let base = lake.base(&lake.source);
    let c = call(
        &base,
        "PUT",
        format!("/iceberg/v1/buckets/{warehouse}"),
        &[],
    );
    let (status, text) = ask(lake, keys, c, &what).await?;
    if status != 200 {
        return Err(refused(&what, status, &text));
    }
    Ok(())
}

async fn namespace(lake: &Rustfs, keys: &Credentials, t: &TableLocation) -> Result<(), Error> {
    let what = format!("POST move/settle namespace {}", t.namespace);
    let base = lake.base(&lake.source);
    let mut c = call(
        &base,
        "POST",
        format!("/iceberg/v1/{}/namespaces", t.warehouse),
        &[],
    );
    c.body = json!({"namespace": [t.namespace], "properties": {}})
        .to_string()
        .into_bytes();
    c.headers.push(("content-type", "application/json"));
    let (status, text) = ask(lake, keys, c, &what).await?;
    if status != 200 && status != 409 {
        return Err(refused(&what, status, &text));
    }
    Ok(())
}

/// The table registered at its location; already there at the same one
/// counts; another location is why not.
async fn register(
    lake: &Rustfs,
    keys: &Credentials,
    t: &TableLocation,
) -> Result<Result<(), String>, Error> {
    let what = format!("POST move/settle register {}.{}", t.namespace, t.name);
    let base = lake.base(&lake.source);
    let path = format!(
        "/iceberg/v1/{}/namespaces/{}/register",
        t.warehouse, t.namespace
    );
    let mut c = call(&base, "POST", path, &[]);
    c.body = json!({"name": t.name, "metadata-location": t.location})
        .to_string()
        .into_bytes();
    c.headers.push(("content-type", "application/json"));
    let (status, text) = ask(lake, keys, c, &what).await?;
    if status == 200 {
        return Ok(Ok(()));
    }
    if status != 409 {
        let said: Value = serde_json::from_str(&text).unwrap_or_default();
        let msg = said["error"]["message"]
            .as_str()
            .unwrap_or("")
            .chars()
            .take(160)
            .collect::<String>();
        return Ok(Err(format!("HTTP {status} {msg}").trim_end().to_string()));
    }
    let path = format!(
        "/iceberg/v1/{}/namespaces/{}/tables/{}",
        t.warehouse, t.namespace, t.name
    );
    let (status, text) = ask(lake, keys, call(&base, "GET", path, &[]), &what).await?;
    if status != 200 {
        return Err(failed(
            &what,
            format!("HTTP {status} loading the registered table"),
        ));
    }
    let loaded: Value = serde_json::from_str(&text).unwrap_or_default();
    if loaded["metadata-location"].as_str() == Some(t.location.as_str()) {
        Ok(Ok(()))
    } else {
        Ok(Err("registered at another location".into()))
    }
}
