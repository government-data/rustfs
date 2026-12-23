//! Layers buckets (quality decision 0114, amendment of 2026-12-22, later:
//! layers per bucket): a data bucket the core marked for layers holds
//! datasets' tables in its own Iceberg table catalog.
//!
//! - `PUT /layers/{name}` with the bucket's query-engine keys: the bucket's
//!   table bucket (RustFS's `PUT /iceberg/v1/buckets/{name}`), versioning
//!   on, the lifecycle rules that expire or move current objects taken off
//!   (their `Expiration` with days or a date and their `Transition`; a rule
//!   left with nothing goes; noncurrent versions' and delete markers'
//!   expiry stay), and the engine's user `qde…` with a canned policy
//!   `qd-engine-<name>` over that bucket and its table catalog alone, the
//!   query engine's actions on the warehouse. Every call again on every
//!   round (the core's hourly reconcile), each a no-op when it holds.
//!   RustFS 1.0.7 does not apply lifecycle to a table bucket's tables; the
//!   rules are taken off so nobody counts on them and none ever deletes a
//!   table's file.
//! - `GET /layers/{name}/tables`: the namespaces of its table catalog (none
//!   when it is not a table bucket): a bucket holding tables is never
//!   unmarked.
//! - `DELETE /layers/{name}?access_key=`: the engine's user and its policy
//!   removed.
//!
//! Table maintenance (snapshot expiry, orphan files) is not enabled here:
//! RustFS 1.0.7's own (`…/tables/{t}/maintenance/…`) only queued jobs that
//! never finished in `tools/verify/rustfs_layers.sh`; tables keep the
//! platform's own maintain, as in the warehouse.
//!
//! Every call is signed with the lake's admin keys; no key is logged.

use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use contracts::lake_admin::{
    self as wire, current_rules, lifecycle_rules, Credentials, ErrorCode, LayersApplied,
    LayersTables,
};

use crate::credentials;
use crate::data_buckets::may_be_data;
use crate::replication::{put_xml, versioning_xml};
use crate::routes::{admin, body, not_serving_or_lake, Error};
use crate::rustfs::{call, code, Answer, Rustfs};

/// The steps, as a failure names them.
pub const BUCKET: &str = "layers_bucket";
pub const TABLES: &str = "layers_tables";
pub const VERSIONING: &str = "layers_versioning";
pub const LIFECYCLE: &str = "layers_lifecycle";
pub const NAMESPACES: &str = "layers_namespaces";
pub const REMOVE: &str = "layers_remove";

/// Whether `bucket` may hold layers: a data bucket whose catalogs take no
/// other's name (`maint`, `maint-…` may not).
pub fn may_hold_layers(bucket: &str) -> bool {
    may_be_data(bucket) && bucket != "maint" && !bucket.starts_with("maint-")
}

/// The engine user's canned policy's name.
pub fn policy_name(bucket: &str) -> String {
    format!("qd-engine-{bucket}")
}

/// What the engine of a layers bucket may do: the query engine's actions
/// on the warehouse (`credentials::QUERY_ENGINE_POLICY`), on that bucket
/// alone. Pure.
pub fn policy(bucket: &str) -> String {
    credentials::QUERY_ENGINE_POLICY.replace("qd-lake", bucket)
}

/// `xml` with what expires or moves current objects taken off: each
/// rule's `Expiration` holding `Days` or `Date` and its `Transition`s; a
/// rule left with no action is dropped. The rules touched, named as
/// [`current_rules`] names them, and the document to write (`None`: delete
/// the lifecycle, nothing left). Pure; nothing to take off gives `xml`
/// unchanged.
pub fn strip_current(xml: &str) -> (Vec<String>, Option<String>) {
    let stripped = current_rules(&lifecycle_rules(xml));
    if stripped.is_empty() {
        return (stripped, Some(xml.to_string()));
    }
    let (Some(start), Some(end)) = (xml.find("<Rule>"), xml.rfind("</Rule>")) else {
        return (stripped, Some(xml.to_string()));
    };
    let (head, tail) = (&xml[..start], &xml[end + "</Rule>".len()..]);
    let mut kept = Vec::new();
    for rule in blocks(&xml[start..end + "</Rule>".len()], "Rule") {
        let enabled = rule.contains("<Status>Enabled</Status>");
        let mut rule = rule.to_string();
        if enabled {
            rule = drop_blocks(&rule, "Transition", |_| true);
            rule = drop_blocks(&rule, "Expiration", |b| {
                b.contains("<Days>") || b.contains("<Date>")
            });
        }
        let acts = [
            "Expiration",
            "Transition",
            "NoncurrentVersion",
            "AbortIncompleteMultipartUpload",
        ]
        .iter()
        .any(|a| rule.contains(&format!("<{a}")));
        if acts {
            kept.push(rule);
        }
    }
    if kept.is_empty() {
        return (stripped, None);
    }
    (stripped, Some(format!("{head}{}{tail}", kept.concat())))
}

/// Each `<tag>…</tag>` of `s`, in order (not nested).
fn blocks<'a>(s: &'a str, tag: &str) -> Vec<&'a str> {
    let (open, close) = (format!("<{tag}>"), format!("</{tag}>"));
    let mut out = Vec::new();
    let mut rest = s;
    while let Some(i) = rest.find(&open) {
        let Some(j) = rest[i..].find(&close) else {
            break;
        };
        out.push(&rest[i..i + j + close.len()]);
        rest = &rest[i + j + close.len()..];
    }
    out
}

/// `s` without each `<tag>…</tag>` block `drop` says.
fn drop_blocks(s: &str, tag: &str, drop: impl Fn(&str) -> bool) -> String {
    let mut out = s.to_string();
    for b in blocks(s, tag) {
        if drop(b) {
            out = out.replacen(b, "", 1);
        }
    }
    out
}

/// A step's answer: 200 (or `ok`) passes.
fn passed(step: &str, answer: Answer, ok: &[u16]) -> Result<String, Error> {
    match answer {
        Ok((status, text)) if status == 200 || ok.contains(&status) => Ok(text),
        Ok((status, text)) => {
            let detail = format!("HTTP {status} {}", code(&text))
                .trim_end()
                .to_string();
            Err(Error::new(
                not_serving_or_lake(&detail),
                format!("{step}: {detail}"),
            ))
        }
        Err(detail) => Err(Error::new(
            ErrorCode::Unavailable,
            format!("{step}: {detail}"),
        )),
    }
}

/// Makes `bucket` a layers bucket with `engine` as its engine's keys.
pub async fn apply(
    lake: &Rustfs,
    bucket: &str,
    keys: &Credentials,
    engine: &Credentials,
) -> Result<LayersApplied, Error> {
    let base = lake.base(&lake.source);
    let path = format!("/{bucket}");
    // From the list of buckets: the own admin user's HEAD of a data
    // bucket is refused whether it is there or not.
    match crate::data_buckets::has(lake, bucket, keys).await {
        Ok(true) => {}
        Ok(false) => {
            return Err(Error::new(
                ErrorCode::Unknown,
                format!("{BUCKET}: no bucket {bucket} in the lake"),
            ))
        }
        Err(detail) => {
            return Err(Error::new(
                not_serving_or_lake(&detail),
                format!("{BUCKET}: {detail}"),
            ))
        }
    }
    let tables = format!("/iceberg/v1/buckets/{bucket}");
    passed(
        TABLES,
        lake.send(keys, call(&base, "PUT", tables, &[])).await,
        &[],
    )?;
    let versioning = put_xml(&base, &path, "versioning", versioning_xml());
    passed(VERSIONING, lake.send(keys, versioning).await, &[])?;
    let read = call(&base, "GET", path.clone(), &[("lifecycle", "")]);
    let xml = match lake.send(keys, read).await {
        Ok((404, _)) => String::new(),
        other => passed(LIFECYCLE, other, &[])?,
    };
    let (stripped, keep) = strip_current(&xml);
    if !stripped.is_empty() {
        let answer = match keep {
            Some(doc) => {
                lake.send(keys, put_xml(&base, &path, "lifecycle", doc))
                    .await
            }
            None => {
                let delete = call(&base, "DELETE", path.clone(), &[("lifecycle", "")]);
                lake.send(keys, delete).await
            }
        };
        passed(LIFECYCLE, answer, &[204])?;
        tracing::warn!(bucket, rules = ?stripped, "lifecycle rules on current objects taken off a layers bucket");
    }
    if let Some(why) = credentials::refused(engine, keys) {
        return Err(Error::new(
            ErrorCode::Invalid,
            format!("engine keys: {why}"),
        ));
    }
    credentials::ensure_with(lake, &policy_name(bucket), &policy(bucket), keys, engine)
        .await
        .map_err(|f| {
            Error::new(
                not_serving_or_lake(&f.detail),
                format!("{}: {}", f.step, f.detail),
            )
        })?;
    Ok(LayersApplied {
        stripped,
        maintained: 0,
    })
}

/// The namespaces of `bucket`'s table catalog, every page.
pub async fn namespaces(
    lake: &Rustfs,
    bucket: &str,
    keys: &Credentials,
) -> Result<Vec<String>, Error> {
    let base = lake.base(&lake.source);
    let mut out = Vec::new();
    let mut token: Option<String> = None;
    for _ in 0..1000 {
        let mut query: Vec<(&str, &str)> = Vec::new();
        if let Some(t) = &token {
            query.push(("pageToken", t));
        }
        let path = format!("/iceberg/v1/{bucket}/namespaces");
        let answer = lake.send(keys, call(&base, "GET", path, &query)).await;
        let text = match answer {
            Ok((404, _)) => return Ok(out),
            other => passed(NAMESPACES, other, &[])?,
        };
        let page: serde_json::Value = serde_json::from_str(&text)
            .map_err(|_| Error::new(ErrorCode::Lake, format!("{NAMESPACES}: not JSON")))?;
        for ns in page["namespaces"].as_array().into_iter().flatten() {
            let parts: Vec<&str> = ns
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|p| p.as_str())
                .collect();
            if !parts.is_empty() {
                out.push(parts.join("."));
            }
        }
        token = page["next-page-token"].as_str().map(str::to_string);
        if token.is_none() {
            return Ok(out);
        }
    }
    Ok(out)
}

/// Removes the engine's user `access_key` and its policy.
pub async fn remove(
    lake: &Rustfs,
    bucket: &str,
    access_key: &str,
    keys: &Credentials,
) -> Result<(), Error> {
    let base = lake.base(&lake.source);
    let user = call(
        &base,
        "DELETE",
        "/rustfs/admin/v3/remove-user".into(),
        &[("accessKey", access_key)],
    );
    passed(REMOVE, lake.send(keys, user).await, &[204, 404])?;
    let name = policy_name(bucket);
    let policy = call(
        &base,
        "DELETE",
        "/rustfs/admin/v3/remove-canned-policy".into(),
        &[("name", name.as_str())],
    );
    passed(REMOVE, lake.send(keys, policy).await, &[204, 404])?;
    Ok(())
}

fn checked(name: &str, what: &str) -> Result<(), Error> {
    if may_hold_layers(name) {
        Ok(())
    } else {
        Err(Error::new(
            ErrorCode::Invalid,
            format!("{what}: not a bucket that may hold layers"),
        ))
    }
}

pub(crate) async fn apply_route(
    State(lake): State<Arc<Rustfs>>,
    Path(name): Path<String>,
    map: HeaderMap,
    bytes: Bytes,
) -> Result<Json<LayersApplied>, Error> {
    let what = format!("PUT layers/{name}");
    checked(&name, &what)?;
    let setup: wire::LayersSetup = body(&bytes, &what)?;
    let keys = admin(&lake, &map, &what).await?;
    let applied = apply(&lake, &name, &keys, &setup.engine).await?;
    tracing::info!(bucket = %name, stripped = applied.stripped.len(), "a layers bucket is made");
    Ok(Json(applied))
}

pub(crate) async fn tables_route(
    State(lake): State<Arc<Rustfs>>,
    Path(name): Path<String>,
    map: HeaderMap,
) -> Result<Json<LayersTables>, Error> {
    let what = format!("GET layers/{name}/tables");
    checked(&name, &what)?;
    let keys = admin(&lake, &map, &what).await?;
    Ok(Json(LayersTables {
        namespaces: namespaces(&lake, &name, &keys).await?,
    }))
}

#[derive(serde::Deserialize)]
pub(crate) struct Removed {
    access_key: String,
}

pub(crate) async fn remove_route(
    State(lake): State<Arc<Rustfs>>,
    Path(name): Path<String>,
    Query(q): Query<Removed>,
    map: HeaderMap,
) -> Result<Response, Error> {
    let what = format!("DELETE layers/{name}");
    checked(&name, &what)?;
    let keys = admin(&lake, &map, &what).await?;
    remove(&lake, &name, &q.access_key, &keys).await?;
    tracing::info!(bucket = %name, "a layers bucket's engine user removed");
    Ok(StatusCode::NO_CONTENT.into_response())
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    const NS: &str = r#"<LifecycleConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/">"#;

    #[test]
    fn what_touches_current_objects_is_taken_off_and_the_rest_kept() {
        let xml = format!(
            "{NS}<Rule><ID>rot</ID><Filter><Prefix>x/</Prefix></Filter><Status>Enabled</Status>\
             <Expiration><Days>30</Days></Expiration><NoncurrentVersionExpiration><NoncurrentDays>7</NoncurrentDays>\
             </NoncurrentVersionExpiration></Rule>\
             <Rule><ID>move</ID><Status>Enabled</Status><Transition><Days>5</Days><StorageClass>C</StorageClass></Transition></Rule>\
             <Rule><ID>off</ID><Status>Disabled</Status><Expiration><Days>1</Days></Expiration></Rule>\
             <Rule><ID>markers</ID><Status>Enabled</Status><Expiration><ExpiredObjectDeleteMarker>true</ExpiredObjectDeleteMarker></Expiration></Rule>\
             </LifecycleConfiguration>"
        );
        let (stripped, kept) = strip_current(&xml);
        assert_eq!(stripped, ["rot", "move"]);
        let kept = kept.unwrap();
        let rules = lifecycle_rules(&kept);
        let ids: Vec<_> = rules.iter().map(|r| r.id.clone().unwrap()).collect();
        assert_eq!(ids, ["rot", "off", "markers"]);
        assert_eq!(rules[0].noncurrent_days, Some(7));
        assert_eq!(rules[0].expire_days, None);
        assert_eq!(rules[1].expire_days, Some(1), "a disabled rule is left");
        assert!(kept.contains("<ExpiredObjectDeleteMarker>true"));
        assert!(current_rules(&rules).is_empty());
        assert!(kept.starts_with(NS) && kept.ends_with("</LifecycleConfiguration>"));

        let only = format!("{NS}<Rule><Status>Enabled</Status><Expiration><Date>2027-01-01T00:00:00Z</Date></Expiration></Rule></LifecycleConfiguration>");
        assert_eq!(strip_current(&only), (vec!["#1".to_string()], None));
        let fine = format!("{NS}<Rule><ID>k</ID><Status>Enabled</Status><NoncurrentVersionExpiration><NoncurrentDays>7</NoncurrentDays></NoncurrentVersionExpiration></Rule></LifecycleConfiguration>");
        assert_eq!(strip_current(&fine), (vec![], Some(fine.clone())));
        assert_eq!(strip_current(""), (vec![], Some(String::new())));
    }

    #[test]
    fn the_engine_reaches_its_bucket_alone() {
        let p: serde_json::Value = serde_json::from_str(&policy("datos-a")).unwrap();
        for s in p["Statement"].as_array().unwrap() {
            assert_eq!(
                s["Resource"],
                serde_json::json!(["arn:aws:s3:::datos-a", "arn:aws:s3:::datos-a/*"])
            );
        }
        assert!(!policy("datos-a").contains("qd-lake"));
        assert!(may_hold_layers("datos-a"));
        for not in ["maint", "maint-x", "qd-lake", "x"] {
            assert!(!may_hold_layers(not), "{not}");
        }
    }

    proptest! {
        /// Whatever rules come, none touching current objects is left.
        #[test]
        fn nothing_on_current_objects_is_left(rules in prop::collection::vec((0u8..4, any::<bool>(), any::<bool>()), 0..6)) {
            let mut xml = NS.to_string();
            for (i, (kind, enabled, noncurrent)) in rules.iter().enumerate() {
                let status = if *enabled { "Enabled" } else { "Disabled" };
                let act = match kind {
                    0 => "<Expiration><Days>3</Days></Expiration>",
                    1 => "<Expiration><Date>2027-01-01T00:00:00Z</Date></Expiration>",
                    2 => "<Transition><Days>3</Days><StorageClass>C</StorageClass></Transition>",
                    _ => "<Expiration><ExpiredObjectDeleteMarker>true</ExpiredObjectDeleteMarker></Expiration>",
                };
                let nc = if *noncurrent { "<NoncurrentVersionExpiration><NoncurrentDays>2</NoncurrentDays></NoncurrentVersionExpiration>" } else { "" };
                xml.push_str(&format!("<Rule><ID>r{i}</ID><Status>{status}</Status>{act}{nc}</Rule>"));
            }
            xml.push_str("</LifecycleConfiguration>");
            let before = lifecycle_rules(&xml);
            let (stripped, kept) = strip_current(&xml);
            prop_assert_eq!(&stripped, &current_rules(&before));
            if let Some(kept) = kept {
                let after = lifecycle_rules(&kept);
                prop_assert!(current_rules(&after).is_empty());
                let nc_before = before.iter().filter(|r| r.noncurrent_days.is_some()).count();
                let nc_after = after.iter().filter(|r| r.noncurrent_days.is_some()).count();
                prop_assert_eq!(nc_before, nc_after, "noncurrent expiry kept");
            } else {
                prop_assert!(before.iter().all(|r| r.touches_current() && r.noncurrent_days.is_none()));
            }
        }
    }
}
