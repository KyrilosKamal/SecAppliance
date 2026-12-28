//! Hostile DB -> report: stored strings are untrusted at render time.
use secappliance_core::{Finding, HostResult, PortResult, Severity};
use secappliance_storage::Storage;

#[test]
fn hostile_stored_strings_do_not_inject_html() {
    let dir = std::env::temp_dir().join(format!("seca-hostile-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let store = Storage::open(&dir.join("t.db")).unwrap();
    let payload = "\"><script>alert(1)</script><img src=x onerror=alert(2)>";
    let scan = store
        .create_scan(payload, "op", &serde_json::json!({"target": payload}))
        .unwrap();
    let host = HostResult {
        ip: "10.0.0.1".into(),
        hostname: Some(payload.into()),
        alive: true,
        ports: vec![PortResult {
            port: 80,
            protocol: "tcp".into(),
            service_name: Some(payload.into()),
            banner: Some(payload.into()),
            service_info: serde_json::Value::Null,
        }],
    };
    let hid = store.insert_host(scan, &host).unwrap();
    store
        .insert_finding(
            hid,
            &Finding {
                title: payload.into(),
                severity: Severity::High,
                description: payload.into(),
                remediation: payload.into(),
                host_ip: Some("10.0.0.1".into()),
                port: Some(80),
                protocol: None,
                target_url: Some("javascript:alert(3)".into()),
                evidence: serde_json::Value::Null,
                source: String::new(),
            },
        )
        .unwrap();
    let data = store.load_scan(scan).unwrap();
    let html = secappliance_report::render_html(&data, "4.0.1");
    assert!(!html.contains("<script>alert(1)"), "script injected");
    assert!(!html.contains("<img src=x onerror"), "img injected");
    assert!(html.contains("&lt;script&gt;"), "payload should be escaped");
    let sarif: serde_json::Value =
        serde_json::from_str(&secappliance_report::render_sarif(&data, "4.0.1")).unwrap();
    assert_eq!(sarif["version"], "2.1.0");
    let _ = std::fs::remove_dir_all(&dir);
}
