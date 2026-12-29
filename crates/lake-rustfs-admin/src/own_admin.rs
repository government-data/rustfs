//! The adapter's own admin user (quality-sdk decision 0019, Open 1 ruled
//! 2026-11-30): made and kept on the lake from the lake's root keys, which
//! the lake's role already gets, so the core need not send admin keys.
//!
//! Its access key is [`ACCESS_KEY`]; its secret is derived from the root
//! keys (HMAC-SHA256 of the root access key under the root secret), so the
//! adapter writes nothing and gets the same keys after every restart; a
//! new root secret gives a new admin secret, set again on the next call.
//! Root signs only the three calls that make the user; every other call is
//! signed with the user. Neither key is logged or answered.

use contracts::lake_admin::Credentials;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use tokio::sync::OnceCell;

use crate::credentials::{self, User};
use crate::rustfs::Rustfs;

/// The own admin user's access key.
pub const ACCESS_KEY: &str = "qd-lake-admin";

/// What the own admin user may do: everything in the warehouses
/// (`qd-lake`, core decision 0101) and the stores (`qd-store-*`), the admin
/// API (to make users and policies), and of every other bucket only list
/// it, make it, read its location and lifecycle (Settings → Lake's data
/// buckets, quality decision 0114 amended 2026-12-22: never a data bucket's
/// objects), and set its versioning and lifecycle (a layers bucket's,
/// layers per bucket: versioned, no rule on current objects), and read and
/// set its event rules (a files source's events, 2026-12-24). One line, as `tools/verify/rustfs_stores.sh` reads
/// it.
pub const ADMIN_POLICY: &str = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:*"],"Resource":["arn:aws:s3:::qd-lake","arn:aws:s3:::qd-lake/*","arn:aws:s3:::qd-store-*","arn:aws:s3:::qd-store-*/*"]},{"Effect":"Allow","Action":["admin:*"],"Resource":["arn:aws:s3:::*"]},{"Effect":"Allow","Action":["s3:ListAllMyBuckets","s3:CreateBucket","s3:GetBucketLocation","s3:GetBucketLifecycle","s3:PutBucketLifecycle","s3:GetBucketVersioning","s3:PutBucketVersioning","s3:GetBucketNotification","s3:PutBucketNotification"],"Resource":["arn:aws:s3:::*"]}]}"#;

/// The own admin user's kind: its canned policy's name and text.
pub const ADMIN: User = User {
    policy_name: "qd-lake-admin",
    policy: ADMIN_POLICY,
};

/// The root keys and the admin user made from them, once per process.
pub struct OwnAdmin {
    root: Credentials,
    made: OnceCell<Credentials>,
}

impl std::fmt::Debug for OwnAdmin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("OwnAdmin(…)")
    }
}

impl OwnAdmin {
    pub fn new(root: Credentials) -> Self {
        Self {
            root,
            made: OnceCell::new(),
        }
    }

    /// The lake's root keys: what a site replication's peers sign with
    /// (core decision 0110). Never logged.
    pub fn root(&self) -> &Credentials {
        &self.root
    }

    /// The admin user's keys, derived from the root keys.
    pub fn keys(&self) -> Credentials {
        derive(&self.root)
    }

    /// The admin user's keys, the user made (or set again to them) with
    /// root on the first call that succeeds; a failure is tried again on
    /// the next call.
    pub async fn ensured(&self, lake: &Rustfs) -> Result<Credentials, credentials::Failed> {
        let made = self.made.get_or_try_init(|| async {
            let keys = self.keys();
            credentials::ensure(lake, ADMIN, &self.root, &keys).await?;
            tracing::info!(user = ACCESS_KEY, "the adapter's own admin user is made");
            Ok::<_, credentials::Failed>(keys)
        });
        made.await.cloned()
    }
}

/// The admin keys derived from `root`.
pub fn derive(root: &Credentials) -> Credentials {
    let mut mac = Hmac::<Sha256>::new_from_slice(root.secret_key.as_bytes())
        .expect("HMAC takes a key of any length");
    mac.update(b"qd-lake-admin/1:");
    mac.update(root.access_key.as_bytes());
    let secret = mac
        .finalize()
        .into_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    Credentials {
        access_key: ACCESS_KEY.into(),
        secret_key: secret,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn root(access: &str, secret: &str) -> Credentials {
        Credentials {
            access_key: access.into(),
            secret_key: secret.into(),
        }
    }

    #[test]
    fn the_admin_keys_are_the_same_for_the_same_root_and_differ_otherwise() {
        let a = derive(&root("qdroot", "a-root-secret-0123456789"));
        assert_eq!(a, derive(&root("qdroot", "a-root-secret-0123456789")));
        assert_eq!(a.access_key, ACCESS_KEY);
        assert_eq!(a.secret_key.len(), 64);
        assert_ne!(a, derive(&root("qdroot", "another-root-secret-012")));
        assert_ne!(a, derive(&root("qdroot2", "a-root-secret-0123456789")));
        assert!(!a.secret_key.contains("a-root-secret"));
    }

    #[test]
    fn the_admin_policy_reaches_warehouses_stores_the_admin_api_and_other_buckets_names() {
        let p: serde_json::Value = serde_json::from_str(ADMIN_POLICY).unwrap();
        let s = p["Statement"].as_array().unwrap();
        assert_eq!(s[0]["Action"], serde_json::json!(["s3:*"]));
        for r in s[0]["Resource"].as_array().unwrap() {
            let r = r.as_str().unwrap();
            assert!(r.contains(":::qd-lake") || r.contains("qd-store-*"), "{r}");
        }
        assert_eq!(s[1]["Action"], serde_json::json!(["admin:*"]));
        // Other buckets: listed, made, their lifecycle read; no object.
        for a in s[2]["Action"].as_array().unwrap() {
            let a = a.as_str().unwrap();
            assert!(!a.contains("Object") && a != "s3:*", "{a}");
        }
    }
}
