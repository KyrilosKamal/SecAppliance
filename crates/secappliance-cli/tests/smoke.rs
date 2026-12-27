//! End-to-end smoke: loopback HTTP fixture → binary scan → all reports.
//! Windows live-host validation is NOT claimed here (see docs/FEATURE_PARITY.md).

use std::io::{Read, Write};
use std::net::TcpListener;
use std::process::Command;
use std::time::Duration;

fn serve_http_once() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut s = match stream {
                Ok(s) => s,
                Err(_) => continue,
            };
            let mut buf = [0u8; 2048];
            let _ = s.read(&mut buf);
            let resp = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nServer: SmokeTest/1.0\r\nContent-Length: 2\r\n\r\nok";
            let _ = s.write_all(resp.as_bytes());
            std::thread::sleep(Duration::from_millis(50));
        }
    });
    port
}

#[test]
fn loopback_scan_produces_all_reports() {
    let port = serve_http_once();
    let dir = std::env::temp_dir().join(format!("seca-smoke-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let bin = env!("CARGO_BIN_EXE_secappliance");
    let out = Command::new(bin)
        .args([
            "scan",
            "-t",
            "127.0.0.1",
            "-p",
            &port.to_string(),
            "-w",
            &port.to_string(),
            "--format",
            "all",
            "-o",
            dir.join("reports").to_str().unwrap(),
            "--operator",
            "smoke-test",
        ])
        .env("SECAPPLIANCE_DATA_DIR", dir.join("data"))
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    for ext in ["html", "json", "sarif"] {
        let p = dir.join("reports").join(format!("secappliance-1.{ext}"));
        assert!(p.is_file(), "missing {ext} report");
    }
    let data: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(dir.join("reports/secappliance-1.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(data["status"], "completed");
    assert!(data["findings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|f| f["title"]
            .as_str()
            .unwrap_or("")
            .contains("Content-Security-Policy")));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn windows_gates_fail_closed() {
    let bin = env!("CARGO_BIN_EXE_secappliance");
    // No explicit authorization -> Windows assessment refused.
    let out = Command::new(bin)
        .args([
            "scan",
            "-t",
            "127.0.0.1",
            "--windows-assessment",
            "-u",
            "admin",
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("requires explicit authorization"));
    // WinRM is gone.
    let out = Command::new(bin)
        .args(["scan", "-t", "127.0.0.1", "-a", "winrm"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("WinRM removed"));
}
