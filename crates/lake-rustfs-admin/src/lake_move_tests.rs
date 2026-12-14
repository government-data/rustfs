use serde_json::json;

use super::missing_buckets;

#[test]
fn a_bucket_a_site_lacks_is_missing() {
    let status = json!({"BucketStats": {
        "qd-lake": {"a": {"HasBucket": true}, "b": {"HasBucket": false}},
        "qd-store-core-backups": {"a": {"HasBucket": true}, "b": {"HasBucket": true}},
        "qd-store-observability-logs": {"a": {"HasBucket": false}, "b": {"HasBucket": false}}
    }});
    assert_eq!(
        missing_buckets(&status),
        vec![
            "qd-lake".to_string(),
            "qd-store-observability-logs".to_string()
        ]
    );
}

#[test]
fn every_bucket_on_every_site_or_no_stats_misses_nothing() {
    let status = json!({"BucketStats": {
        "qd-lake": {"a": {"HasBucket": true}, "b": {"HasBucket": true}}
    }});
    assert!(missing_buckets(&status).is_empty());
    assert!(missing_buckets(&json!({"enabled": true})).is_empty());
}
