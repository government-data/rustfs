//! The lake's buckets and its data buckets (quality decision 0114,
//! amendment of 2026-12-22): `GET /buckets` lists every bucket, with a
//! bucket's lifecycle rules when it is not one of the platform's own;
//! `PUT /buckets/{name}` makes a bucket unless it is there (never an
//! internal one); `PUT /data-buckets` writes the STS issuer's ceiling
//! (`qd-sts-issuer`) again as the warehouse's plus reading the data
//! buckets, so a session narrowed to a claimed prefix may read there and
//! nothing more is reachable; on a layers bucket (quality decision 0114,
//! layers per bucket) it holds what it holds on the warehouse, objects and
//! table catalog, so the core's catalog calls and jobs' sessions there
//! work as in the warehouse. Every call is signed with the lake's admin
//! keys. The lifecycle is only read here: an administrator edits it in the
//! lake's console.

use contracts::lake_admin::{lifecycle_rules, BucketInfo, Buckets, Credentials};
use serde_json::{json, Value};

use crate::credentials::{Failed, STEP_POLICY, STS_ISSUER, STS_ISSUER_POLICY};
use crate::rustfs::{call, code, Answer, Rustfs};

/// Every bucket whose name starts so is the platform's own.
pub const INTERNAL_PREFIX: &str = "qd-";

/// Whether `bucket` is one of the platform's own (the warehouse, the
/// modules' stores, the backups): never listed with its lifecycle, never
/// made here, never a data bucket.
pub fn is_internal(bucket: &str) -> bool {
    bucket.starts_with(INTERNAL_PREFIX)
}

/// Whether `bucket` may be a data bucket: a bucket's name (3 to 63 of
/// `a-z`, `0-9`, `-`, not starting or ending in `-`), not internal.
pub fn may_be_data(bucket: &str) -> bool {
    let b = bucket.as_bytes();
    (3..=63).contains(&b.len())
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
        && b[0] != b'-'
        && b[b.len() - 1] != b'-'
        && !is_internal(bucket)
}

/// The STS issuer's ceiling with reading `data` (each a data bucket; the
/// others are left out). Pure: the same buckets, sorted, give the same
/// text; none gives the warehouse's ceiling as it is.
pub fn issuer_policy(data: &[String], layers: &[String]) -> String {
    let mut buckets: Vec<&str> = data
        .iter()
        .map(String::as_str)
        .filter(|b| may_be_data(b))
        .collect();
    buckets.sort_unstable();
    buckets.dedup();
    if buckets.is_empty() {
        return STS_ISSUER_POLICY.to_string();
    }
    let mut policy: Value = serde_json::from_str(STS_ISSUER_POLICY).expect("a policy");
    let mut layered: Vec<&str> = layers
        .iter()
        .map(String::as_str)
        .filter(|b| crate::layers::may_hold_layers(b) && buckets.contains(b))
        .collect();
    layered.sort_unstable();
    layered.dedup();
    if !layered.is_empty() {
        let resources: Vec<String> = layered
            .iter()
            .flat_map(|b| [format!("arn:aws:s3:::{b}"), format!("arn:aws:s3:::{b}/*")])
            .collect();
        let base = policy["Statement"].as_array().expect("statements").clone();
        for mut statement in base {
            statement["Resource"] = json!(resources);
            policy["Statement"]
                .as_array_mut()
                .expect("statements")
                .push(statement);
        }
    }
    let resources: Vec<String> = buckets
        .iter()
        .flat_map(|b| [format!("arn:aws:s3:::{b}"), format!("arn:aws:s3:::{b}/*")])
        .collect();
    policy["Statement"]
        .as_array_mut()
        .expect("statements")
        .push(json!({
            "Effect": "Allow",
            "Action": ["s3:GetBucketLocation", "s3:ListBucket", "s3:GetObject"],
            "Resource": resources,
        }));
    policy.to_string()
}

/// Reads the bucket names and creation dates of an S3
/// `ListAllMyBucketsResult`. Pure.
pub fn listed_buckets(xml: &str) -> Vec<(String, Option<String>)> {
    let Ok(doc) = roxmltree::Document::parse(xml) else {
        return Vec::new();
    };
    doc.descendants()
        .filter(|n| n.has_tag_name("Bucket"))
        .filter_map(|b| {
            let text = |tag: &str| {
                b.children()
                    .find(|c| c.has_tag_name(tag))
                    .and_then(|c| c.text())
                    .map(str::to_string)
            };
            Some((text("Name")?, text("CreationDate")))
        })
        .collect()
}

/// Every bucket of the lake, with a bucket's lifecycle when it is not
/// internal (`Some(vec![])`: none set; `None`: not read).
pub async fn list(lake: &Rustfs, keys: &Credentials) -> Result<Buckets, String> {
    let base = lake.base(&lake.source);
    let text = ok(lake.send(keys, call(&base, "GET", "/".into(), &[])).await)?;
    let mut buckets = Vec::new();
    for (name, created_at) in listed_buckets(&text) {
        let lifecycle = if is_internal(&name) {
            None
        } else {
            let asked = call(&base, "GET", format!("/{name}"), &[("lifecycle", "")]);
            match lake.send(keys, asked).await {
                Ok((200, xml)) => Some(lifecycle_rules(&xml)),
                Ok((404, _)) => Some(Vec::new()),
                _ => None,
            }
        };
        buckets.push(BucketInfo {
            name,
            created_at,
            lifecycle,
        });
    }
    Ok(Buckets { buckets })
}

/// Whether the lake has `bucket`, from its list of buckets: the own admin
/// user may list the buckets but not a data bucket's objects, and RustFS
/// answers its `HEAD /<bucket>` 403 whether the bucket is there or not.
pub async fn has(lake: &Rustfs, bucket: &str, keys: &Credentials) -> Result<bool, String> {
    let base = lake.base(&lake.source);
    let text = ok(lake.send(keys, call(&base, "GET", "/".into(), &[])).await)?;
    Ok(listed_buckets(&text).iter().any(|(name, _)| name == bucket))
}

/// Makes `bucket` unless the lake has it; `true` when made.
pub async fn make(lake: &Rustfs, bucket: &str, keys: &Credentials) -> Result<bool, String> {
    if has(lake, bucket, keys).await? {
        return Ok(false);
    }
    let base = lake.base(&lake.source);
    ok(lake
        .send(keys, call(&base, "PUT", format!("/{bucket}"), &[]))
        .await)?;
    Ok(true)
}

/// Writes the STS issuer's ceiling with reading `data`: the canned policy
/// replaced by name, the user it is attached to unchanged.
pub async fn apply(
    lake: &Rustfs,
    data: &[String],
    layers: &[String],
    keys: &Credentials,
) -> Result<(), Failed> {
    let base = lake.base(&lake.source);
    let name = [("name", STS_ISSUER.policy_name)];
    let mut put = call(
        &base,
        "PUT",
        "/rustfs/admin/v3/add-canned-policy".into(),
        &name,
    );
    put.body = issuer_policy(data, layers).into_bytes();
    match lake.send(keys, put).await {
        Ok((200, _)) => Ok(()),
        Ok((status, text)) => Err(Failed {
            step: STEP_POLICY,
            detail: format!("HTTP {status} {}", code(&text))
                .trim_end()
                .to_string(),
        }),
        Err(detail) => Err(Failed {
            step: STEP_POLICY,
            detail,
        }),
    }
}

fn ok(answer: Answer) -> Result<String, String> {
    match answer {
        Ok((200, text)) => Ok(text),
        Ok((status, text)) => Err(format!("HTTP {status} {}", code(&text))
            .trim_end()
            .to_string()),
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn the_ceiling_reads_the_data_buckets_and_never_an_internal_one() {
        assert_eq!(issuer_policy(&[], &[]), STS_ISSUER_POLICY);
        let internal = ["qd-lake".to_string(), "qd-store-core-backups".into()];
        assert_eq!(issuer_policy(&internal, &[]), STS_ISSUER_POLICY);
        let text = issuer_policy(&["files".into(), "qd-lake".into(), "Bad".into()], &[]);
        let policy: Value = serde_json::from_str(&text).unwrap();
        let statements = policy["Statement"].as_array().unwrap();
        assert_eq!(statements.len(), 3);
        assert_eq!(
            statements[2]["Resource"],
            json!(["arn:aws:s3:::files", "arn:aws:s3:::files/*"])
        );
        assert_eq!(
            statements[2]["Action"],
            json!(["s3:GetBucketLocation", "s3:ListBucket", "s3:GetObject"])
        );
        // The warehouse's statements stay as they were.
        let base: Value = serde_json::from_str(STS_ISSUER_POLICY).unwrap();
        assert_eq!(&statements[..2], base["Statement"].as_array().unwrap());
    }

    #[test]
    fn a_bucket_list_is_read() {
        let xml = r#"<?xml version="1.0"?><ListAllMyBucketsResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Owner><ID>x</ID></Owner><Buckets><Bucket><Name>files</Name><CreationDate>2026-12-22T10:00:00Z</CreationDate></Bucket><Bucket><Name>qd-lake</Name></Bucket></Buckets></ListAllMyBucketsResult>"#;
        assert_eq!(
            listed_buckets(xml),
            vec![
                ("files".into(), Some("2026-12-22T10:00:00Z".into())),
                ("qd-lake".into(), None)
            ]
        );
        assert!(listed_buckets("not xml").is_empty());
    }

    #[test]
    fn on_a_layers_bucket_the_ceiling_holds_the_warehouses_statements() {
        let data = ["datos-a".to_string(), "files".into()];
        let text = issuer_policy(&data, &["datos-a".into(), "maint-x".into(), "other".into()]);
        let policy: Value = serde_json::from_str(&text).unwrap();
        let statements = policy["Statement"].as_array().unwrap();
        let base: Value = serde_json::from_str(STS_ISSUER_POLICY).unwrap();
        let base = base["Statement"].as_array().unwrap();
        assert_eq!(statements.len(), base.len() * 2 + 1);
        for (i, s) in statements[base.len()..base.len() * 2].iter().enumerate() {
            assert_eq!(s["Action"], base[i]["Action"]);
            assert_eq!(
                s["Resource"],
                json!(["arn:aws:s3:::datos-a", "arn:aws:s3:::datos-a/*"])
            );
        }
    }

    proptest! {
        /// Whatever names come, the ceiling's extra statement never names
        /// an internal bucket nor one that is not a bucket's name.
        #[test]
        fn no_internal_bucket_reaches_the_ceiling(names in prop::collection::vec("(qd-)?[a-z0-9-]{0,8}", 0..6)) {
            let policy: Value = serde_json::from_str(&issuer_policy(&names, &names)).unwrap();
            let statements = policy["Statement"].as_array().unwrap();
            for s in statements.iter().skip(2) {
                for r in s["Resource"].as_array().unwrap() {
                    let r = r.as_str().unwrap().trim_start_matches("arn:aws:s3:::");
                    let b = r.trim_end_matches("/*");
                    prop_assert!(may_be_data(b), "{}", b);
                }
            }
        }
    }
}
