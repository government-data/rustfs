use serde_json::json;

use super::*;

#[test]
fn a_pools_nodes_and_drives_come_from_its_cmdline() {
    let one = endpoints("https://lake-1:9000/data/{1...4}");
    assert_eq!(one, (vec!["lake-1".to_string()], 4));
    let several = endpoints("https://lake-{3...4}:9000/data/1");
    assert_eq!(
        several,
        (vec!["lake-3".to_string(), "lake-4".to_string()], 2)
    );
    let both = endpoints("https://lake-{3...5}:9000/data/{1...2}");
    assert_eq!(both.0, vec!["lake-3", "lake-4", "lake-5"]);
    assert_eq!(both.1, 6);
    let listed = endpoints("https://lake-1:9000/data/1 https://lake-1:9000/data/2");
    assert_eq!(listed, (vec!["lake-1".to_string()], 2));
    assert_eq!(endpoints("/data/{1...4}"), (Vec::new(), 4));
    assert_eq!(endpoints("/data"), (Vec::new(), 1));
}

#[test]
fn a_pool_of_the_list_reads_with_its_space_and_decommission() {
    let idle = json!({"id": 0, "cmdline": "/data/{1...4}", "totalSize": 400,
        "currentSize": 300, "usedSize": 100, "decommissionStatus": "none",
        "decommissionInfo": null});
    let read_idle = read(&idle, "lake-1").unwrap();
    assert_eq!(read_idle.nodes, vec!["lake-1"]);
    assert_eq!(
        (
            read_idle.drives,
            read_idle.total_bytes,
            read_idle.free_bytes
        ),
        (4, 400, 300)
    );
    assert_eq!(read_idle.decommission, Decommission::None);
    assert_eq!(read_idle.progress, None);

    let running = json!({"id": 1, "cmdline": "https://lake-2:9000/data/{1...4}",
        "totalSize": 400, "currentSize": 300, "usedSize": 100,
        "decommissionStatus": "running", "decommissionInfo": {
            "startTime": "2026-12-09T20:50:07Z", "complete": false, "failed": false,
            "canceled": false, "objectsDecommissioned": 28, "bytesDecommissioned": 6604,
            "objectsDecommissionedFailed": 1, "bytesDecommissionedFailed": 10}});
    let pool = read(&running, "lake-1").unwrap();
    assert_eq!(pool.nodes, vec!["lake-2"]);
    assert_eq!(pool.decommission, Decommission::Running);
    let progress = pool.progress.unwrap();
    assert_eq!((progress.objects_moved, progress.bytes_moved), (28, 6604));
    assert_eq!((progress.objects_failed, progress.bytes_failed), (1, 10));
    assert_eq!(progress.started_at.as_deref(), Some("2026-12-09T20:50:07Z"));
    assert!(read(&json!({"cmdline": "x"}), "lake-1").is_none());
}

#[test]
fn a_decommission_is_read_from_its_word_or_its_flags() {
    let info = |k: &str| json!({k: true});
    assert_eq!(
        decommission_of(Some("complete"), &Value::Null),
        Decommission::Complete
    );
    assert_eq!(
        decommission_of(Some("canceled"), &Value::Null),
        Decommission::Canceled
    );
    assert_eq!(decommission_of(None, &info("failed")), Decommission::Failed);
    assert_eq!(
        decommission_of(Some("queued"), &info("complete")),
        Decommission::Complete
    );
    assert_eq!(
        decommission_of(Some("queued"), &json!({})),
        Decommission::Running
    );
    assert_eq!(decommission_of(None, &Value::Null), Decommission::None);
}

#[test]
fn the_lakes_refusals_of_a_pool_are_conflicts_with_its_message() {
    let xml = |c: &str, m: &str| {
        format!("<?xml version=\"1.0\"?><Error><Code>{c}</Code><Message>{m}</Message></Error>")
    };
    let out = refused(
        "POST x",
        400,
        &xml("InvalidArgument", "target pool is already decommissioned"),
    );
    let response = axum::response::IntoResponse::into_response(out);
    assert_eq!(response.status(), 409);
    let other = refused("POST x", 500, &xml("InternalError", "boom"));
    let response = axum::response::IntoResponse::into_response(other);
    assert_eq!(response.status(), 502);
}
