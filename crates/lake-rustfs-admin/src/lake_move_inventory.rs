//! What a lake holds, for the move's comparison and its settling (core
//! decision 0110): every bucket's current objects and bytes (the hidden
//! table files left out: RustFS lists them on a site replication's target
//! only), its versioning, lock and lifecycle, and every Iceberg table's
//! current metadata.

use contracts::lake_admin::Credentials;
use serde_json::Value;

use super::{ask, failed, refused, replicating, HIDDEN};
use crate::move_wire::{BucketInventory, MoveInventory, TableLocation};
use crate::routes::Error;
use crate::rustfs::{call, Rustfs};

/// What this lake holds now.
pub async fn inventory(lake: &Rustfs, keys: &Credentials) -> Result<MoveInventory, Error> {
    let what = "GET move/inventory";
    let base = lake.base(&lake.source);
    // Every bucket, by root: RustFS lists a user only the buckets its policy
    // names, and refuses the list (403) while there is none (an empty
    // target).
    let root = lake.own.as_ref().map_or(keys, |own| own.root());
    let (status, text) = ask(lake, root, call(&base, "GET", "/".into(), &[]), what).await?;
    if status != 200 {
        return Err(refused(what, status, &text));
    }
    let mut out = MoveInventory::default();
    for name in tags(&text, "Name") {
        let (objects, bytes) = count(lake, keys, &base, &name).await?;
        let versioning = config(lake, keys, &base, &name, "versioning").await?;
        out.buckets.push(BucketInventory {
            versioning: versioning.is_some_and(|v| v.contains("<Status>Enabled</Status>")),
            lock: config(lake, keys, &base, &name, "object-lock").await?,
            lifecycle: config(lake, keys, &base, &name, "lifecycle").await?,
            name: name.clone(),
            objects,
            bytes,
        });
        out.tables.extend(tables(lake, keys, &base, &name).await?);
    }
    out.replicating = replicating(lake, keys, &base).await?;
    Ok(out)
}

/// Every `<tag>`'s text in `xml`.
fn tags(xml: &str, tag: &str) -> Vec<String> {
    roxmltree::Document::parse(xml)
        .map(|d| {
            d.descendants()
                .filter(|n| n.has_tag_name(tag))
                .filter_map(|n| n.text().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

/// The bucket's current objects and their bytes, the hidden table files
/// left out.
async fn count(
    lake: &Rustfs,
    keys: &Credentials,
    base: &str,
    bucket: &str,
) -> Result<(u64, u64), Error> {
    let what = format!("GET move/inventory {bucket}");
    let (mut objects, mut bytes, mut token) = (0u64, 0u64, None::<String>);
    loop {
        let mut query = vec![("list-type", "2"), ("max-keys", "1000")];
        if let Some(t) = token.as_deref() {
            query.push(("continuation-token", t));
        }
        let c = call(base, "GET", format!("/{bucket}"), &query);
        let (status, text) = ask(lake, keys, c, &what).await?;
        if status != 200 {
            return Err(refused(&what, status, &text));
        }
        let doc = roxmltree::Document::parse(&text).map_err(|e| failed(&what, e.to_string()))?;
        for item in doc.descendants().filter(|n| n.has_tag_name("Contents")) {
            let child = |t: &str| {
                item.children()
                    .find(|c| c.has_tag_name(t))
                    .and_then(|c| c.text())
            };
            if child("Key").is_some_and(|k| k.starts_with(HIDDEN)) {
                continue;
            }
            objects += 1;
            bytes += child("Size")
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(0);
        }
        let truncated = tags(&text, "IsTruncated")
            .first()
            .is_some_and(|t| t == "true");
        token = tags(&text, "NextContinuationToken").into_iter().next();
        if !truncated || token.is_none() {
            return Ok((objects, bytes));
        }
    }
}

/// The bucket's `?sub` configuration, when it has one.
async fn config(
    lake: &Rustfs,
    keys: &Credentials,
    base: &str,
    bucket: &str,
    sub: &'static str,
) -> Result<Option<String>, Error> {
    let what = format!("GET {bucket}?{sub}");
    let c = call(base, "GET", format!("/{bucket}"), &[(sub, "")]);
    let (status, text) = ask(lake, keys, c, &what).await?;
    Ok((status == 200).then_some(text))
}

/// The warehouse's tables, when `bucket` is one (table-enabled).
async fn tables(
    lake: &Rustfs,
    keys: &Credentials,
    base: &str,
    bucket: &str,
) -> Result<Vec<TableLocation>, Error> {
    let what = format!("GET move/inventory {bucket} tables");
    let get = |path: String| call(base, "GET", path, &[]);
    let (status, text) = ask(
        lake,
        keys,
        get(format!("/iceberg/v1/{bucket}/namespaces")),
        &what,
    )
    .await?;
    if status != 200 {
        // Not a table bucket (400), or none here.
        return Ok(Vec::new());
    }
    let listed: Value = serde_json::from_str(&text).unwrap_or_default();
    let mut out = Vec::new();
    for ns in listed["namespaces"].as_array().into_iter().flatten() {
        let Some(ns) = ns
            .as_array()
            .and_then(|p| p.first())
            .and_then(Value::as_str)
        else {
            continue;
        };
        let path = format!("/iceberg/v1/{bucket}/namespaces/{ns}/tables");
        let (status, text) = ask(lake, keys, get(path), &what).await?;
        if status != 200 {
            return Err(refused(&what, status, &text));
        }
        let ids: Value = serde_json::from_str(&text).unwrap_or_default();
        for id in ids["identifiers"].as_array().into_iter().flatten() {
            let Some(name) = id["name"].as_str() else {
                continue;
            };
            let path = format!("/iceberg/v1/{bucket}/namespaces/{ns}/tables/{name}");
            let (status, text) = ask(lake, keys, get(path), &what).await?;
            if status != 200 {
                return Err(refused(&what, status, &text));
            }
            let loaded: Value = serde_json::from_str(&text).unwrap_or_default();
            if let Some(location) = loaded["metadata-location"].as_str() {
                out.push(TableLocation {
                    warehouse: bucket.to_string(),
                    namespace: ns.to_string(),
                    name: name.to_string(),
                    location: location.to_string(),
                });
            }
        }
    }
    Ok(out)
}
