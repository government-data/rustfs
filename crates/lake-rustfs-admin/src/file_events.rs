//! A files source's events (quality decision 0114, amendment of
//! 2026-12-24): RustFS posts each object created or removed under a prefix
//! a module reads to that module, through one webhook target the adapter
//! makes with RustFS's admin API (no restart), and per bucket one rule per
//! prefix (`PutBucketNotificationConfiguration`). The wire is the core's
//! `contracts::lake_admin` file events, named here until the pinned
//! `contracts` has them (the same names and JSON).
//!
//! The target ([`TARGET`]) posts with the lake machine's certificate (the
//! files `compose/rustfs-tls.sh` writes for RustFS, which RustFS reads
//! again when renewed) and the module's bearer token, trusts the
//! installation's CA, and keeps what it could not deliver in
//! [`QUEUE_DIR`], on the lake's data disk (`compose/rustfs-drives.sh`
//! links it there): it follows the disk under DRBD, and a pool's node keeps
//! its own. Checked against RustFS 1.0.7 and 1.1.0: the target is active in
//! a second and kept across restarts, a delivery is at least once (a
//! receiver down gets the queue when back, with repeats), a target a rule
//! names is not deleted (500), so the rules go first; 1.0.7 deletes with
//! `DELETE …/reset`, 1.1.0 with `DELETE` alone. Neither the token nor a
//! key is logged.

use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use contracts::lake_admin::{Credentials, ErrorCode};
use serde::{Deserialize, Serialize};

use crate::data_buckets::{is_internal, may_be_data};
use crate::routes::{admin, body, not_serving_or_lake, Error};
use crate::rustfs::{call, code, Rustfs};

/// `PUT` with [`EventsTarget`], `DELETE`.
pub const TARGET_PATH: &str = "/lake-admin/v1/file-events/target";
/// `PUT` with [`BucketEvents`].
pub const BUCKET_PATH: &str = "/lake-admin/v1/file-events/buckets/{bucket}";

/// The target's name: its ARN is [`ARN`].
pub const TARGET: &str = "qdfiles";
/// The ARN a bucket's rule names.
pub const ARN: &str = "arn:rustfs:sqs::qdfiles:webhook";
/// The rules' ids the adapter writes start so (`qd-<owner>-<n>`).
pub const RULE_PREFIX: &str = "qd-";

/// Where RustFS keeps what it could not deliver: a link to `.qd-events`
/// on the lake's first drive (`compose/rustfs-drives.sh`).
pub const QUEUE_DIR: &str = "/tmp/qd-events";
/// How many events wait at most.
pub const QUEUE_LIMIT: &str = "100000";
/// The lake machine's certificate and key as RustFS reads them
/// (`compose/rustfs-tls.sh`), and the installation's CA.
pub const CLIENT_CERT: &str = "/run/rustfs-tls/rustfs_cert.pem";
pub const CLIENT_KEY: &str = "/run/rustfs-tls/rustfs_key.pem";
pub const CLIENT_CA: &str = "/run/qd-node/ca.crt";

/// Where the lake posts and the token it sends.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventsTarget {
    pub endpoint: String,
    pub token: String,
}

impl std::fmt::Debug for EventsTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EventsTarget")
            .field("endpoint", &self.endpoint)
            .finish_non_exhaustive()
    }
}

/// The target as RustFS lists it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventsTargetState {
    pub arn: String,
    #[serde(default)]
    pub status: String,
}

/// One owner's rules on a bucket.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BucketEvents {
    pub owner: String,
    #[serde(default)]
    pub prefixes: Vec<String>,
}

/// Whether `owner` may name rules: 1 to 40 of `a-z`, `0-9`, `-`.
pub fn valid_owner(owner: &str) -> bool {
    (1..=40).contains(&owner.len())
        && owner
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// A prefix: empty, or folders each ending in `/` (no `..`, no empty part).
pub fn valid_prefix(prefix: &str) -> bool {
    prefix.is_empty()
        || (prefix.len() <= 512
            && prefix.ends_with('/')
            && !prefix.starts_with('/')
            && prefix[..prefix.len() - 1]
                .split('/')
                .all(|p| !p.is_empty() && p != "." && p != "..")
            && !prefix.chars().any(char::is_control))
}

/// The target's settings as RustFS's admin API takes them.
pub fn target_body(t: &EventsTarget) -> serde_json::Value {
    let kv = |k: &str, v: &str| serde_json::json!({ "key": k, "value": v });
    serde_json::json!({ "key_values": [
        kv("enable", "on"),
        kv("endpoint", &t.endpoint),
        kv("auth_token", &t.token),
        kv("queue_dir", QUEUE_DIR),
        kv("queue_limit", QUEUE_LIMIT),
        kv("client_cert", CLIENT_CERT),
        kv("client_key", CLIENT_KEY),
        kv("client_ca", CLIENT_CA),
    ]})
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn ours(id: &str, owner: Option<&str>) -> bool {
    match owner {
        Some(o) => id.starts_with(&format!("{RULE_PREFIX}{o}-")),
        None => id.starts_with(RULE_PREFIX),
    }
}

/// A bucket's notification configuration with `owner`'s rules (every
/// rule of ours when `None`) replaced by one per prefix, the others kept
/// as they were. `current`: the bucket's configuration as RustFS gave it
/// (empty: none).
pub fn merged(current: &str, owner: Option<&str>, prefixes: &[String]) -> String {
    let mut kept = String::new();
    if let Ok(doc) = roxmltree::Document::parse(current) {
        let root = doc.root_element();
        for child in root.children().filter(roxmltree::Node::is_element) {
            let id = child
                .children()
                .find(|n| n.has_tag_name("Id"))
                .and_then(|n| n.text())
                .unwrap_or_default();
            if child.has_tag_name("QueueConfiguration") && ours(id, owner) {
                continue;
            }
            kept.push_str(&current[child.range()]);
        }
    }
    let mut out = String::from(
        r#"<NotificationConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/">"#,
    );
    out.push_str(&kept);
    for (n, prefix) in prefixes.iter().enumerate() {
        let id = format!("{RULE_PREFIX}{}-{}", owner.unwrap_or("x"), n + 1);
        out.push_str(&format!(
            "<QueueConfiguration><Id>{id}</Id><Queue>{ARN}</Queue>\
             <Event>s3:ObjectCreated:*</Event><Event>s3:ObjectRemoved:*</Event>"
        ));
        if !prefix.is_empty() {
            out.push_str(&format!(
                "<Filter><S3Key><FilterRule><Name>prefix</Name><Value>{}</Value>\
                 </FilterRule></S3Key></Filter>",
                xml_escape(prefix)
            ));
        }
        out.push_str("</QueueConfiguration>");
    }
    out.push_str("</NotificationConfiguration>");
    out
}

/// The prefixes `owner`'s rules name in a configuration.
pub fn prefixes_of(current: &str, owner: &str) -> Vec<String> {
    let Ok(doc) = roxmltree::Document::parse(current) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for q in doc
        .descendants()
        .filter(|n| n.has_tag_name("QueueConfiguration"))
    {
        let id = q
            .children()
            .find(|n| n.has_tag_name("Id"))
            .and_then(|n| n.text())
            .unwrap_or_default();
        if !ours(id, Some(owner)) {
            continue;
        }
        let value = q
            .descendants()
            .find(|n| n.has_tag_name("Value"))
            .and_then(|n| n.text())
            .unwrap_or_default();
        out.push(value.to_string());
    }
    out
}

fn failed(what: &str, status: u16, text: &str) -> Error {
    let detail = format!("HTTP {status} {}", code(text))
        .trim_end()
        .to_string();
    Error::new(not_serving_or_lake(&detail), format!("{what}: {detail}"))
}

fn unreached(what: &str, e: &str) -> Error {
    Error::new(ErrorCode::Unavailable, format!("{what}: {e}"))
}

/// The target as RustFS lists it (empty status when not listed).
async fn listed(lake: &Rustfs, keys: &Credentials) -> Result<EventsTargetState, Error> {
    let what = "GET target list";
    let base = lake.base(&lake.source);
    let asked = call(&base, "GET", "/rustfs/admin/v3/target/list".into(), &[]);
    let (status, text) = lake
        .send(keys, asked)
        .await
        .map_err(|e| unreached(what, &e))?;
    if status != 200 {
        return Err(failed(what, status, &text));
    }
    let list: serde_json::Value = serde_json::from_str(&text).unwrap_or_default();
    let status = list["notification_endpoints"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|e| e["account_id"] == TARGET && e["service"] == "webhook")
        .and_then(|e| e["status"].as_str())
        .unwrap_or_default()
        .to_string();
    Ok(EventsTargetState {
        arn: ARN.into(),
        status,
    })
}

/// `PUT /file-events/target`: the target made (again), as RustFS lists it.
pub async fn put_target_route(
    State(lake): State<Arc<Rustfs>>,
    map: HeaderMap,
    bytes: Bytes,
) -> Result<Json<EventsTargetState>, Error> {
    let what = "PUT file-events target";
    let asked: EventsTarget = body(&bytes, what)?;
    if !asked.endpoint.starts_with("https://") || asked.token.len() < 16 {
        let message = format!("{what}: an https endpoint and a token are needed");
        return Err(Error::new(ErrorCode::Invalid, message));
    }
    let keys = admin(&lake, &map, what).await?;
    let base = lake.base(&lake.source);
    let path = format!("/rustfs/admin/v3/target/notify_webhook/{TARGET}");
    let mut put = call(&base, "PUT", path, &[]);
    put.body = target_body(&asked).to_string().into_bytes();
    let (status, text) = lake
        .send(&keys, put)
        .await
        .map_err(|e| unreached(what, &e))?;
    if status != 200 {
        return Err(failed(what, status, &text));
    }
    let state = listed(&lake, &keys).await?;
    tracing::info!(target = TARGET, endpoint = %asked.endpoint, status = %state.status,
        "the lake's file-events target is made");
    Ok(Json(state))
}

/// A bucket's notification configuration (empty when it has none).
async fn configuration(lake: &Rustfs, keys: &Credentials, bucket: &str) -> Result<String, Error> {
    let what = "GET bucket notification";
    let base = lake.base(&lake.source);
    let asked = call(&base, "GET", format!("/{bucket}"), &[("notification", "")]);
    match lake.send(keys, asked).await {
        Ok((200, text)) => Ok(text),
        Ok((404, _)) => Ok(String::new()),
        Ok((status, text)) => Err(failed(what, status, &text)),
        Err(e) => Err(unreached(what, &e)),
    }
}

async fn write(lake: &Rustfs, keys: &Credentials, bucket: &str, xml: String) -> Result<(), Error> {
    let what = "PUT bucket notification";
    let base = lake.base(&lake.source);
    let mut put = call(&base, "PUT", format!("/{bucket}"), &[("notification", "")]);
    put.headers.push(("content-type", "application/xml"));
    put.body = xml.into_bytes();
    match lake.send(keys, put).await {
        Ok((200 | 204, _)) => Ok(()),
        Ok((status, text)) => Err(failed(what, status, &text)),
        Err(e) => Err(unreached(what, &e)),
    }
}

/// `PUT /file-events/buckets/{bucket}`: `owner`'s rules on the bucket.
pub async fn put_bucket_route(
    State(lake): State<Arc<Rustfs>>,
    Path(bucket): Path<String>,
    map: HeaderMap,
    bytes: Bytes,
) -> Result<Json<BucketEvents>, Error> {
    let what = "PUT file-events bucket";
    let asked: BucketEvents = body(&bytes, what)?;
    if !may_be_data(&bucket) || !valid_owner(&asked.owner) {
        let message = format!("{what}: not a data bucket or not an owner's name");
        return Err(Error::new(ErrorCode::Invalid, message));
    }
    if let Some(bad) = asked.prefixes.iter().find(|p| !valid_prefix(p)) {
        let message = format!("{what}: {bad:?} is not a prefix");
        return Err(Error::new(ErrorCode::Invalid, message));
    }
    let mut prefixes = asked.prefixes.clone();
    prefixes.sort();
    prefixes.dedup();
    let keys = admin(&lake, &map, what).await?;
    let current = configuration(&lake, &keys, &bucket).await?;
    let mut had = prefixes_of(&current, &asked.owner);
    had.sort();
    if had != prefixes {
        write(
            &lake,
            &keys,
            &bucket,
            merged(&current, Some(&asked.owner), &prefixes),
        )
        .await?;
        tracing::info!(
            bucket,
            owner = asked.owner,
            prefixes = prefixes.len(),
            "a bucket's file events set"
        );
    }
    Ok(Json(BucketEvents {
        owner: asked.owner,
        prefixes,
    }))
}

/// `DELETE /file-events/target`: every bucket's rules of ours taken off,
/// then the target.
pub async fn delete_target_route(
    State(lake): State<Arc<Rustfs>>,
    map: HeaderMap,
) -> Result<StatusCode, Error> {
    let what = "DELETE file-events target";
    let keys = admin(&lake, &map, what).await?;
    let base = lake.base(&lake.source);
    let (status, text) = lake
        .send(&keys, call(&base, "GET", "/".into(), &[]))
        .await
        .map_err(|e| unreached(what, &e))?;
    if status != 200 {
        return Err(failed(what, status, &text));
    }
    for (bucket, _) in crate::data_buckets::listed_buckets(&text) {
        if is_internal(&bucket) {
            continue;
        }
        let current = configuration(&lake, &keys, &bucket).await?;
        if current.contains(ARN) || current.contains(&format!("<Id>{RULE_PREFIX}")) {
            write(&lake, &keys, &bucket, merged(&current, None, &[])).await?;
        }
    }
    let path = format!("/rustfs/admin/v3/target/notify_webhook/{TARGET}");
    for path in [path.clone(), format!("{path}/reset")] {
        match lake.send(&keys, call(&base, "DELETE", path, &[])).await {
            Ok((200 | 204, _)) => {
                tracing::info!(target = TARGET, "the lake's file-events target is deleted");
                return Ok(StatusCode::NO_CONTENT);
            }
            // 1.0.7 serves the delete under `/reset` only.
            Ok((404 | 405 | 501, _)) => continue,
            Ok((status, text)) => return Err(failed(what, status, &text)),
            Err(e) => return Err(unreached(what, &e)),
        }
    }
    Err(Error::new(ErrorCode::Lake, format!("{what}: not served")))
}

#[cfg(test)]
mod tests {
    use super::*;

    const OTHER: &str = r#"<?xml version="1.0" encoding="UTF-8"?><NotificationConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><QueueConfiguration><Id>theirs</Id><Queue>arn:rustfs:sqs::x:webhook</Queue><Event>s3:ObjectCreated:*</Event></QueueConfiguration><QueueConfiguration><Id>qd-quality-1</Id><Queue>arn:rustfs:sqs::qdfiles:webhook</Queue><Event>s3:ObjectCreated:*</Event><Filter><S3Key><FilterRule><Name>prefix</Name><Value>old/</Value></FilterRule></S3Key></Filter></QueueConfiguration></NotificationConfiguration>"#;

    #[test]
    fn an_owners_rules_are_replaced_and_the_others_kept() {
        let xml = merged(OTHER, Some("quality"), &["a/".into(), "b & c/".into()]);
        assert!(xml.contains("<Id>theirs</Id>"), "{xml}");
        assert!(!xml.contains("old/"), "{xml}");
        assert!(xml.contains("<Id>qd-quality-1</Id>"));
        assert!(xml.contains("<Value>b &amp; c/</Value>"));
        assert!(roxmltree::Document::parse(&xml).is_ok());
        assert_eq!(prefixes_of(&xml, "quality"), ["a/", "b & c/"]);
        assert_eq!(prefixes_of(OTHER, "quality"), ["old/"]);
        assert!(prefixes_of(OTHER, "other").is_empty());
    }

    #[test]
    fn no_prefix_takes_the_rules_off_and_the_whole_bucket_has_no_filter() {
        let off = merged(OTHER, Some("quality"), &[]);
        assert!(!off.contains("qd-quality"), "{off}");
        assert!(off.contains("theirs"));
        let all = merged("", Some("quality"), &[String::new()]);
        assert!(all.contains("<Id>qd-quality-1</Id>") && !all.contains("<Filter>"));
        let none = merged(OTHER, None, &[]);
        assert!(!none.contains("qdfiles"), "{none}");
    }

    #[test]
    fn the_target_carries_the_machine_files_and_the_queue() {
        let t = EventsTarget {
            endpoint: "https://m.test/modules/quality/x".into(),
            token: "fake-token-0123456789".into(),
        };
        let b = target_body(&t).to_string();
        for want in [QUEUE_DIR, CLIENT_CERT, CLIENT_KEY, CLIENT_CA, "m.test"] {
            assert!(b.contains(want), "{want}");
        }
        assert!(!format!("{t:?}").contains("fake-token"));
    }

    #[test]
    fn prefixes_and_owners() {
        assert!(valid_prefix(""));
        assert!(valid_prefix("a/b c/"));
        assert!(!valid_prefix("a"));
        assert!(!valid_prefix("/a/"));
        assert!(!valid_prefix("a/../"));
        assert!(!valid_prefix("a//"));
        assert!(valid_owner("quality"));
        assert!(!valid_owner("Q"));
    }
}
