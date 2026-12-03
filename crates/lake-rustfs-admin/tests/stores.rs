//! A module's stores (quality-sdk decision 0019 point 4) and the adapter's
//! own admin user (its Open 1), against the stand-in of a lake's gate:
//! the requests each operation signs, and with whose keys. RustFS itself
//! is in `tools/verify/rustfs_stores.sh`.

mod common;

use std::sync::{Arc, Mutex};

use common::{gate, lake, Seen};
use contracts::lake_admin::{headers, paths, Credentials, StoreOutcome};
use lake_rustfs_admin::{own_admin, store, Certs, Rustfs};
use testkit::tls::TestCa;

const BUCKET: &str = "qd-store-observability-logs";
const OK: (&str, &str) = ("200 OK", "");
const MISSING: (&str, &str) = ("404 Not Found", "");

fn admin() -> Credentials {
    Credentials {
        access_key: "qd-platform-admin".into(),
        secret_key: "5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a".into(),
    }
}

fn root() -> Credentials {
    Credentials {
        access_key: "qdroot0123".into(),
        secret_key: "a-root-secret-of-the-lake-0123456789".into(),
    }
}

fn given() -> Credentials {
    Credentials {
        access_key: "Ab-_store0123456789".into(),
        secret_key: "the-secret-the-agent-issued-for-the-store".into(),
    }
}

fn lines(seen: &Mutex<Vec<Seen>>) -> Vec<String> {
    seen.lock()
        .unwrap()
        .iter()
        .map(|s| s.line.clone())
        .collect()
}

/// The access key a request was signed with.
fn signer(s: &Seen) -> String {
    let at = s.head.find("credential=").expect("signed") + "credential=".len();
    s.head[at..].split('/').next().unwrap().to_string()
}

#[tokio::test]
async fn a_missing_store_is_made_versioned_with_a_day_of_noncurrent_versions() {
    let (port, seen) = gate(vec![MISSING, OK, OK, OK]);
    let outcome = store::ensure(&lake(port), BUCKET, &admin()).await;
    assert_eq!(outcome, StoreOutcome::Made);
    let b = format!("/{BUCKET}");
    assert_eq!(
        lines(&seen),
        [
            format!("head {b} http/1.1"),
            format!("put {b} http/1.1"),
            format!("put {b}?versioning= http/1.1"),
            format!("put {b}?lifecycle= http/1.1"),
        ]
    );
    let seen = seen.lock().unwrap();
    assert!(seen[3].body.contains("<NoncurrentDays>1</NoncurrentDays>"));
    assert!(!seen.iter().any(|s| s.body.contains("ObjectLock")));
    assert!(seen.iter().all(|s| signer(s) == "qd-platform-admin"));
}

#[tokio::test]
async fn a_present_store_is_set_again_and_a_failed_step_is_named() {
    let (port, seen) = gate(vec![OK, OK, OK]);
    let outcome = store::ensure(&lake(port), BUCKET, &admin()).await;
    assert_eq!(outcome, StoreOutcome::Present);
    assert_eq!(lines(&seen).len(), 3);
    let (port, _) = gate(vec![
        OK,
        ("403 Forbidden", "<Error><Code>AccessDenied</Code></Error>"),
    ]);
    let outcome = store::ensure(&lake(port), BUCKET, &admin()).await;
    let failed = StoreOutcome::Failed {
        step: store::VERSIONING.into(),
        detail: "HTTP 403 AccessDenied".into(),
    };
    assert_eq!(outcome, failed);
}

/// The adapter for the stand-in's lake (`with_root`: given the root
/// keys), and the core server's client of it.
async fn served(port: u16, with_root: bool) -> lake_contract::admin_wire::AdminClient {
    let ca = TestCa::new();
    let certs = Arc::new(Certs::from_pem(
        &ca.pem,
        &ca.machine("lake", "localhost").bundle(),
    ));
    let mut lake = Rustfs::new(&format!("http://127.0.0.1:{port}"), "lake-1", certs.clone())
        .with_client(reqwest::Client::new(), "http", port);
    if with_root {
        lake = lake.with_root(root());
    }
    let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("https://localhost:{}", tcp.local_addr().unwrap().port());
    let serving = lake_rustfs_admin::serve(tcp, certs, Arc::new(lake), std::future::pending());
    tokio::spawn(serving);
    let core = ca.machine(lake_rustfs_admin::routes::CALLER_ROLE, "app-1");
    lake_contract::admin_wire::AdminClient::new(&url, &ca.pem, &core.bundle())
}

#[tokio::test]
async fn only_a_store_bucket_is_served_and_without_keys_or_root_nothing_is_asked() {
    let (port, seen) = gate(vec![OK]);
    let core = served(port, false).await;
    let rules = serde_json::json!({});
    let (status, body) = core
        .call("PUT", &paths::store("qd-lake"), Some(&rules))
        .await;
    assert_eq!((status, body["code"].clone()), (400, "invalid".into()));
    let (status, body) = core.call("PUT", &paths::store(BUCKET), Some(&rules)).await;
    assert_eq!((status, body["code"].clone()), (400, "invalid".into()));
    assert!(lines(&seen).is_empty(), "nothing asked");
}

#[tokio::test]
async fn with_the_root_keys_the_adapter_makes_its_admin_once_and_signs_with_it() {
    // add-canned-policy, add-user, attach (root); then the store twice.
    let (port, seen) = gate(vec![OK, OK, OK, MISSING, OK, OK, OK, OK, OK, OK]);
    let core = served(port, true).await;
    let rules = serde_json::json!({});
    let (status, body) = core.call("PUT", &paths::store(BUCKET), Some(&rules)).await;
    assert_eq!((status, body["state"].clone()), (201, "made".into()));
    let (status, body) = core.call("PUT", &paths::store(BUCKET), Some(&rules)).await;
    assert_eq!((status, body["state"].clone()), (200, "present".into()));
    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 10, "the admin made once");
    assert!(seen[0]
        .line
        .contains("add-canned-policy?name=qd-lake-admin"));
    assert!(seen[1].line.contains("add-user?accesskey=qd-lake-admin"));
    assert!(seen[0].body.contains("qd-store-*"));
    let derived = own_admin::derive(&root());
    assert!(seen[1].body.contains(&derived.secret_key));
    assert!(seen[..3]
        .iter()
        .all(|s| signer(s) == root().access_key.to_ascii_lowercase()));
    assert!(seen[3..].iter().all(|s| signer(s) == own_admin::ACCESS_KEY));
}

#[tokio::test]
async fn a_store_user_gets_the_given_keys_and_its_bucket_alone() {
    let (port, seen) = gate(vec![OK, OK, OK]);
    let core = served(port, false).await;
    let request = serde_json::json!({
        "bucket": BUCKET,
        "held": { "access_key": given().access_key, "secret_key": given().secret_key },
    });
    let admin = [(headers::ADMIN_KEYS, headers::encode(&admin()))];
    let path = paths::store_credentials();
    let (status, body) = core.call_with("PUT", &path, Some(&request), &admin).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["access_key"], given().access_key);
    let seen = seen.lock().unwrap();
    assert!(seen[0]
        .line
        .contains(&format!("add-canned-policy?name={BUCKET}")));
    let policy: serde_json::Value = serde_json::from_str(&seen[0].body).unwrap();
    assert_eq!(
        policy["Statement"][0]["Resource"],
        serde_json::json!([
            format!("arn:aws:s3:::{BUCKET}"),
            format!("arn:aws:s3:::{BUCKET}/*")
        ])
    );
    assert!(seen[2].line.contains("set-user-or-group-policy"));
    assert!(seen.iter().all(|s| signer(s) == "qd-platform-admin"));
}

#[tokio::test]
async fn a_store_user_for_another_bucket_or_with_the_admins_key_is_refused() {
    let (port, seen) = gate(vec![]);
    let core = served(port, false).await;
    let admin = [(headers::ADMIN_KEYS, headers::encode(&admin()))];
    let path = paths::store_credentials();
    for (bucket, access) in [
        ("qd-lake", "Ab-_store0123456789"),
        (BUCKET, "qd-platform-admin"),
    ] {
        let request = serde_json::json!({
            "bucket": bucket,
            "held": { "access_key": access, "secret_key": given().secret_key },
        });
        let (status, body) = core.call_with("PUT", &path, Some(&request), &admin).await;
        assert_eq!(
            (status, body["code"].clone()),
            (400, "invalid".into()),
            "{bucket}"
        );
    }
    assert!(lines(&seen).is_empty());
}
