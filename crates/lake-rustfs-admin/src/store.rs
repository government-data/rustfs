//! `PUT /stores/{bucket}` and `PUT /credentials/store` (quality-sdk
//! decision 0019 point 4): a module's bucket of its own, outside the
//! warehouses, and the one user limited to it.
//!
//! The bucket is made when `HEAD` says it is missing, with versioning and
//! its noncurrent versions expiring after [`NONCURRENT_DAYS`] (the module
//! deletes by its own retention), and no object lock. Its user gets the
//! keys its module's agent issued and a canned policy over that bucket's
//! objects alone: no other bucket, no catalog, no admin API. Every call is
//! signed with the lake's admin keys. Verified with RustFS 1.0.5
//! (`tools/verify/rustfs_stores.sh`).

use contracts::lake_admin::{Credentials, StoreOutcome, STORE_BUCKET_PREFIX};

use crate::credentials;
use crate::replication::{lifecycle_days_xml, put_xml, versioning_xml};
use crate::rustfs::{call, Rustfs};
use crate::warehouse::passed;

/// After how many days a store's noncurrent versions expire.
pub const NONCURRENT_DAYS: u32 = 1;

/// The steps, as a failure names them.
pub const BUCKET: &str = "store_bucket";
pub const VERSIONING: &str = "store_versioning";
pub const LIFECYCLE: &str = "store_lifecycle";

/// Whether `bucket` is a store's: [`STORE_BUCKET_PREFIX`] then a name, at
/// most 63 of `a-z`, `0-9`, `-`, not ending in `-`.
pub fn is_store(bucket: &str) -> bool {
    bucket.len() <= 63
        && bucket
            .strip_prefix(STORE_BUCKET_PREFIX)
            .is_some_and(|rest| !rest.is_empty())
        && !bucket.ends_with('-')
        && bucket
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// The canned policy of `bucket`'s user: its objects and its listing.
pub fn policy(bucket: &str) -> String {
    format!(
        r#"{{"Version":"2012-10-17","Statement":[{{"Effect":"Allow","Action":["s3:GetBucketLocation","s3:ListBucket","s3:ListBucketMultipartUploads","s3:GetObject","s3:PutObject","s3:DeleteObject","s3:AbortMultipartUpload","s3:ListMultipartUploadParts"],"Resource":["arn:aws:s3:::{bucket}","arn:aws:s3:::{bucket}/*"]}}]}}"#
    )
}

/// Makes `bucket` unless it is there, then sets its versioning and
/// lifecycle (each a no-op when it holds).
pub async fn ensure(lake: &Rustfs, bucket: &str, keys: &Credentials) -> StoreOutcome {
    match make(lake, bucket, keys).await {
        Ok(true) => StoreOutcome::Made,
        Ok(false) => StoreOutcome::Present,
        Err((step, detail)) => StoreOutcome::Failed { step, detail },
    }
}

async fn make(lake: &Rustfs, bucket: &str, keys: &Credentials) -> Result<bool, (String, String)> {
    let base = lake.base(&lake.source);
    let path = format!("/{bucket}");
    let head = lake.send(keys, call(&base, "HEAD", path.clone(), &[]));
    let made = match head.await {
        Ok((404, _)) => {
            let put = lake.send(keys, call(&base, "PUT", path.clone(), &[])).await;
            passed(BUCKET, put)?;
            true
        }
        other => {
            passed(BUCKET, other)?;
            false
        }
    };
    let versioning = put_xml(&base, &path, "versioning", versioning_xml());
    passed(VERSIONING, lake.send(keys, versioning).await)?;
    let lifecycle = put_xml(
        &base,
        &path,
        "lifecycle",
        lifecycle_days_xml(NONCURRENT_DAYS),
    );
    passed(LIFECYCLE, lake.send(keys, lifecycle).await)?;
    Ok(made)
}

/// Makes `bucket`'s user with `given`, or sets it again to them, with the
/// bucket's policy (named as the bucket).
pub async fn ensure_user(
    lake: &Rustfs,
    bucket: &str,
    admin: &Credentials,
    given: &Credentials,
) -> Result<(), credentials::Failed> {
    credentials::ensure_with(lake, bucket, &policy(bucket), admin, given).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_store_bucket_is_a_store() {
        assert!(is_store("qd-store-observability-logs"));
        for not in [
            "qd-lake",
            "qd-store-",
            "qd-store-x-",
            "qd-store-Logs",
            "qd-store-a_b",
            "logs",
        ] {
            assert!(!is_store(not), "{not}");
        }
        assert!(!is_store(&format!("qd-store-{}", "a".repeat(60))));
    }

    #[test]
    fn a_store_policy_names_its_bucket_alone() {
        let p: serde_json::Value = serde_json::from_str(&policy("qd-store-m-logs")).unwrap();
        let s = p["Statement"].as_array().unwrap();
        assert_eq!(s.len(), 1);
        assert_eq!(
            s[0]["Resource"],
            serde_json::json!([
                "arn:aws:s3:::qd-store-m-logs",
                "arn:aws:s3:::qd-store-m-logs/*"
            ])
        );
        for a in s[0]["Action"].as_array().unwrap() {
            let a = a.as_str().unwrap();
            assert!(a.starts_with("s3:") && !a.contains('*'), "{a}");
            assert_ne!(a, "s3:CreateBucket");
        }
    }
}
