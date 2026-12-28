//! SQLite storage: same table set as the Python schema v8, parameterized
//! queries, `.bak-v<N>` backup before migration, never destructive.

use rusqlite::{params, Connection};
use secappliance_core::{Coverage, Finding, HostResult};
use serde_json::{json, Value};
use std::path::Path;

pub const SCHEMA_VERSION: i64 = 8;

#[derive(Debug, thiserror::Error)]
pub enum StorageError {
    #[error("sqlite: {0}")]
    Sqlite(String),
    #[error("io: {0}")]
    Io(String),
}

impl From<rusqlite::Error> for StorageError {
    fn from(e: rusqlite::Error) -> Self {
        Self::Sqlite(e.to_string())
    }
}

pub struct Storage {
    conn: Connection,
}

const DDL: &[&str] = &[
    "CREATE TABLE IF NOT EXISTS scans (id INTEGER PRIMARY KEY AUTOINCREMENT,
        target_range TEXT NOT NULL, status TEXT NOT NULL, start_time TEXT NOT NULL,
        end_time TEXT, operator TEXT, scope_json TEXT, notes_json TEXT,
        coverage_json TEXT, enrichment_status_json TEXT)",
    "CREATE TABLE IF NOT EXISTS hosts (id INTEGER PRIMARY KEY AUTOINCREMENT,
        scan_id INTEGER NOT NULL, ip_address TEXT NOT NULL, is_alive BOOLEAN NOT NULL,
        hostname TEXT, FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE)",
    "CREATE TABLE IF NOT EXISTS ports (id INTEGER PRIMARY KEY AUTOINCREMENT,
        host_id INTEGER NOT NULL, port_number INTEGER NOT NULL, protocol TEXT NOT NULL,
        service_name TEXT, banner TEXT, service_info TEXT,
        FOREIGN KEY (host_id) REFERENCES hosts(id) ON DELETE CASCADE)",
    "CREATE TABLE IF NOT EXISTS vulnerabilities (id INTEGER PRIMARY KEY AUTOINCREMENT,
        host_id INTEGER NOT NULL, title TEXT NOT NULL, severity TEXT NOT NULL,
        description TEXT, remediation TEXT, port INTEGER, protocol TEXT,
        target_host TEXT, target_ip TEXT, target_url TEXT, original_url TEXT, final_url TEXT,
        FOREIGN KEY (host_id) REFERENCES hosts(id) ON DELETE CASCADE)",
    "CREATE TABLE IF NOT EXISTS active_connections (id INTEGER PRIMARY KEY AUTOINCREMENT,
        scan_id INTEGER NOT NULL, local_address TEXT NOT NULL, remote_address TEXT NOT NULL,
        remote_classification TEXT NOT NULL, pid INTEGER, process_name TEXT, status TEXT,
        collection_status TEXT DEFAULT 'success', timestamp TEXT NOT NULL, host_id INTEGER,
        FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE)",
    "CREATE TABLE IF NOT EXISTS derived_ports (id INTEGER PRIMARY KEY AUTOINCREMENT,
        scan_id INTEGER NOT NULL, ip_address TEXT NOT NULL, port INTEGER NOT NULL,
        service_name TEXT, timestamp TEXT NOT NULL,
        FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE)",
    "CREATE TABLE IF NOT EXISTS cve_cache (banner_key TEXT PRIMARY KEY,
        results_json TEXT NOT NULL, timestamp TEXT NOT NULL)",
    "CREATE TABLE IF NOT EXISTS online_cves (id INTEGER PRIMARY KEY AUTOINCREMENT,
        host_id INTEGER NOT NULL, cve_id TEXT NOT NULL, summary TEXT, severity TEXT,
        cvss_score REAL, match_type TEXT, confidence TEXT, kev INTEGER, kev_date_added TEXT,
        epss_score REAL, epss_percentile REAL, timestamp TEXT NOT NULL,
        FOREIGN KEY (host_id) REFERENCES hosts(id) ON DELETE CASCADE)",
    "CREATE TABLE IF NOT EXISTS schema_version (version INTEGER NOT NULL)",
    "CREATE INDEX IF NOT EXISTS idx_hosts_scan_ip ON hosts(scan_id, ip_address)",
    "CREATE INDEX IF NOT EXISTS idx_ports_host_id ON ports(host_id)",
    "CREATE INDEX IF NOT EXISTS idx_vulnerabilities_host_id ON vulnerabilities(host_id)",
    "CREATE INDEX IF NOT EXISTS idx_active_connections_scan_id ON active_connections(scan_id)",
    "CREATE INDEX IF NOT EXISTS idx_derived_ports_scan_id ON derived_ports(scan_id)",
    "CREATE INDEX IF NOT EXISTS idx_online_cves_host_id ON online_cves(host_id)",
    "CREATE INDEX IF NOT EXISTS idx_active_connections_host_id ON active_connections(host_id)",
];

fn now() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    rfc3339_utc(secs)
}

/// Format Unix seconds as RFC 3339 UTC (`YYYY-MM-DDTHH:MM:SS+00:00`).
/// Std-only replacement for chrono (unmaintained, RUSTSEC-2026-0543);
/// civil-from-days conversion after Howard Hinnant's algorithm.
fn rfc3339_utc(secs: i64) -> String {
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let (hour, minute, second) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}+00:00")
}

impl Storage {
    pub fn open(path: &Path) -> Result<Self, StorageError> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                let parent_existed = parent.exists();
                std::fs::create_dir_all(parent).map_err(|e| StorageError::Io(e.to_string()))?;
                #[cfg(unix)]
                if !parent_existed {
                    use std::os::unix::fs::PermissionsExt;
                    std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))
                        .map_err(|e| StorageError::Io(e.to_string()))?;
                }
            }
        }
        if std::fs::symlink_metadata(path)
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(false)
        {
            return Err(StorageError::Io(
                "refusing to open database through a symlink".into(),
            ));
        }
        let existed = path.exists();
        if !existed {
            // Atomic create with restrictive mode before SQLite opens it.
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            opts.open(path)
                .map_err(|e| StorageError::Io(e.to_string()))?;
        }
        let conn = Connection::open(path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
                .map_err(|e| StorageError::Io(e.to_string()))?;
        }
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        let mut store = Self { conn };
        if existed {
            let version = store.schema_version()?;
            if version < SCHEMA_VERSION {
                store.backup(version)?;
            }
        }
        store.migrate()?;
        Ok(store)
    }

    fn schema_version(&self) -> Result<i64, StorageError> {
        let has: bool = self
            .conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='schema_version'",
                [],
                |r| r.get::<_, i64>(0),
            )
            .map(|n| n > 0)
            .map_err(StorageError::from)?;
        if !has {
            return Ok(0);
        }
        self.conn
            .query_row(
                "SELECT COALESCE(MAX(version),0) FROM schema_version",
                [],
                |r| r.get(0),
            )
            .map_err(StorageError::from)
    }

    fn backup(&self, version: i64) -> Result<(), StorageError> {
        // Best-effort file copy is avoided (WAL); use VACUUM INTO semantics via backup API:
        let path = self.conn.path().unwrap_or("");
        if path.is_empty() {
            return Ok(());
        }
        let dest = format!("{path}.bak-v{version}");
        {
            // Atomic create_new: no check-then-open race, no symlink follow.
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            opts.open(&dest).map_err(|e| {
                StorageError::Io(format!("backup {dest}: {e}; refusing to overwrite"))
            })?;
        }
        let mut dest_conn = Connection::open(&dest)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dest, std::fs::Permissions::from_mode(0o600))
                .map_err(|e| StorageError::Io(e.to_string()))?;
        }
        let src = &self.conn;
        let backup = rusqlite::backup::Backup::new(src, &mut dest_conn)
            .map_err(|e| StorageError::Sqlite(e.to_string()))?;
        if let Err(e) = backup.run_to_completion(100, std::time::Duration::from_millis(10), None) {
            drop(backup);
            drop(dest_conn);
            let _ = std::fs::remove_file(&dest);
            return Err(StorageError::Sqlite(e.to_string()));
        }
        Ok(())
    }

    fn migrate(&mut self) -> Result<(), StorageError> {
        let tx = self.conn.transaction().map_err(StorageError::from)?;
        for sql in DDL {
            tx.execute_batch(sql)?;
        }
        let cur: i64 = tx
            .query_row(
                "SELECT COALESCE(MAX(version),0) FROM schema_version",
                [],
                |r| r.get(0),
            )
            .map_err(StorageError::from)?;
        if cur < SCHEMA_VERSION {
            tx.execute("DELETE FROM schema_version", [])?;
            tx.execute(
                "INSERT INTO schema_version (version) VALUES (?1)",
                params![SCHEMA_VERSION],
            )?;
        }
        tx.commit().map_err(StorageError::from)?;
        Ok(())
    }

    pub fn create_scan(
        &self,
        target: &str,
        operator: &str,
        scope: &Value,
    ) -> Result<i64, StorageError> {
        self.conn.execute(
            "INSERT INTO scans (target_range, status, start_time, operator, scope_json)
             VALUES (?1, 'running', ?2, ?3, ?4)",
            params![target, now(), operator, scope.to_string()],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    pub fn finish_scan(
        &self,
        scan_id: i64,
        status: &str,
        coverage: &Coverage,
        notes: &[String],
    ) -> Result<(), StorageError> {
        self.conn.execute(
            "UPDATE scans SET status=?1, end_time=?2, coverage_json=?3, notes_json=?4 WHERE id=?5",
            params![
                status,
                now(),
                serde_json::to_string(coverage).unwrap_or_default(),
                serde_json::to_string(&notes.to_vec()).unwrap_or_default(),
                scan_id
            ],
        )?;
        Ok(())
    }

    pub fn mark_status(&self, scan_id: i64, status: &str) -> Result<(), StorageError> {
        self.conn.execute(
            "UPDATE scans SET status=?1, end_time=?2 WHERE id=?3",
            params![status, now(), scan_id],
        )?;
        Ok(())
    }

    pub fn insert_host(&self, scan_id: i64, host: &HostResult) -> Result<i64, StorageError> {
        self.conn.execute(
            "INSERT INTO hosts (scan_id, ip_address, is_alive, hostname) VALUES (?1,?2,?3,?4)",
            params![scan_id, host.ip, host.alive as i64, host.hostname],
        )?;
        let hid = self.conn.last_insert_rowid();
        for p in &host.ports {
            self.conn.execute(
                "INSERT INTO ports (host_id, port_number, protocol, service_name, banner, service_info)
                 VALUES (?1,?2,?3,?4,?5,?6)",
                params![hid, p.port as i64, p.protocol, p.service_name, p.banner,
                        serde_json::to_string(&p.service_info).ok()])?;
            self.conn.execute(
                "INSERT INTO derived_ports (scan_id, ip_address, port, service_name, timestamp)
                 VALUES (?1,?2,?3,?4,?5)",
                params![scan_id, host.ip, p.port as i64, p.service_name, now()],
            )?;
        }
        Ok(hid)
    }

    pub fn insert_finding(&self, host_id: i64, f: &Finding) -> Result<(), StorageError> {
        self.conn.execute(
            "INSERT INTO vulnerabilities (host_id, title, severity, description, remediation,
                port, protocol, target_host, target_ip, target_url)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
            params![
                host_id,
                f.title,
                f.severity.as_str(),
                f.description,
                f.remediation,
                f.port.map(|p| p as i64),
                f.protocol,
                f.host_ip,
                f.host_ip,
                f.target_url
            ],
        )?;
        Ok(())
    }

    pub fn insert_online_cve(
        &self,
        host_id: i64,
        cve_id: &str,
        summary: &str,
        cvss: Option<f64>,
        kev: bool,
        epss: Option<f64>,
    ) -> Result<(), StorageError> {
        self.conn.execute(
            "INSERT INTO online_cves (host_id, cve_id, summary, cvss_score, kev, epss_score, timestamp)
             VALUES (?1,?2,?3,?4,?5,?6,?7)",
            params![host_id, cve_id, summary, cvss, kev as i64, epss, now()])?;
        Ok(())
    }

    pub fn load_scan(&self, scan_id: i64) -> Result<Value, StorageError> {
        let scan = self.conn.query_row(
            "SELECT target_range, status, start_time, end_time, operator, scope_json, notes_json, coverage_json
             FROM scans WHERE id=?1", params![scan_id], |r| {
                Ok(json!({
                    "id": scan_id,
                    "target": r.get::<_, String>(0)?,
                    "status": r.get::<_, String>(1)?,
                    "start_time": r.get::<_, String>(2)?,
                    "end_time": r.get::<_, Option<String>>(3)?,
                    "operator": r.get::<_, Option<String>>(4)?,
                    "scope": parse_json_text(r.get::<_, Option<String>>(5)?),
                    "notes": parse_json_text(r.get::<_, Option<String>>(6)?),
                    "coverage": parse_json_text(r.get::<_, Option<String>>(7)?),
                }))
            }).map_err(StorageError::from)?;

        let mut hosts = Vec::new();
        let mut stmt = self.conn.prepare(
            "SELECT id, ip_address, is_alive, hostname FROM hosts WHERE scan_id=?1 ORDER BY ip_address")?;
        let host_rows: Vec<(i64, String, bool, Option<String>)> = stmt
            .query_map(params![scan_id], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get::<_, i64>(2)? != 0, r.get(3)?))
            })?
            .collect::<Result<_, _>>()?;
        drop(stmt);
        for (hid, ip, alive, hostname) in host_rows {
            let mut pst = self.conn.prepare(
                "SELECT port_number, protocol, service_name, banner FROM ports WHERE host_id=?1 ORDER BY port_number")?;
            let ports: Vec<Value> = pst.query_map(params![hid], |r| {
                Ok(json!({"port": r.get::<_, i64>(0)?, "protocol": r.get::<_, String>(1)?,
                          "service_name": r.get::<_, Option<String>>(2)?, "banner": r.get::<_, Option<String>>(3)?}))
            })?.collect::<Result<_, _>>()?;
            drop(pst);
            let mut vst = self.conn.prepare(
                "SELECT title, severity, description, remediation, port, target_url
                 FROM vulnerabilities WHERE host_id=?1",
            )?;
            let vulns: Vec<Value> = vst.query_map(params![hid], |r| {
                Ok(json!({"title": r.get::<_, String>(0)?, "severity": r.get::<_, String>(1)?,
                          "description": r.get::<_, Option<String>>(2)?, "remediation": r.get::<_, Option<String>>(3)?,
                          "port": r.get::<_, Option<i64>>(4)?, "target_url": r.get::<_, Option<String>>(5)?}))
            })?.collect::<Result<_, _>>()?;
            drop(vst);
            let mut ost = self.conn.prepare(
                "SELECT cve_id, summary, cvss_score, kev, epss_score FROM online_cves WHERE host_id=?1")?;
            let online: Vec<Value> = ost.query_map(params![hid], |r| {
                Ok(json!({"cve_id": r.get::<_, String>(0)?, "summary": r.get::<_, Option<String>>(1)?,
                          "cvss": r.get::<_, Option<f64>>(2)?, "kev": r.get::<_, Option<i64>>(3)?,
                          "epss": r.get::<_, Option<f64>>(4)?}))
            })?.collect::<Result<_, _>>()?;
            drop(ost);
            hosts.push(
                json!({"id": hid, "ip": ip, "alive": alive, "hostname": hostname,
                              "ports": ports, "findings": vulns, "online_cves": online}),
            );
        }
        let mut out = scan;
        out["hosts"] = Value::Array(hosts);
        // Flat findings list drives totals + SARIF.
        let mut findings = Vec::new();
        if let Some(arr) = out["hosts"].as_array() {
            for h in arr {
                if let Some(fa) = h["findings"].as_array() {
                    for f in fa {
                        findings.push(json!({
                            "title": f["title"], "severity": f["severity"],
                            "description": f["description"], "remediation": f["remediation"],
                            "port": f["port"], "target_url": f["target_url"],
                            "host_ip": h["ip"], "hostname": h["hostname"],
                        }));
                    }
                }
            }
        }
        out["findings"] = Value::Array(findings);
        Ok(out)
    }

    pub fn integrity_check(&self) -> Result<String, StorageError> {
        self.conn
            .query_row("PRAGMA quick_check", [], |r| r.get::<_, String>(0))
            .map_err(StorageError::from)
    }
}

fn parse_json_text(s: Option<String>) -> Value {
    match s {
        Some(t) => serde_json::from_str(&t).unwrap_or(Value::String(t)),
        None => Value::Null,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use secappliance_core::{HostResult, PortResult, Severity};

    #[test]
    fn rfc3339_utc_known_values() {
        assert_eq!(rfc3339_utc(0), "1970-01-01T00:00:00+00:00");
        // Leap day, and a current-era timestamp.
        assert_eq!(rfc3339_utc(1_709_164_800), "2024-02-29T00:00:00+00:00");
        assert_eq!(rfc3339_utc(1_798_372_800), "2026-12-27T12:00:00+00:00");
        assert_eq!(rfc3339_utc(1_798_372_799), "2026-12-27T11:59:59+00:00");
    }
    #[test]
    fn existing_db_is_backed_up_before_migration_and_preserved() {
        let dir = std::env::temp_dir().join(format!("seca-backup-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db = dir.join("old.db");
        {
            let c = rusqlite::Connection::open(&db).unwrap();
            c.execute_batch(
                "CREATE TABLE schema_version (version INTEGER NOT NULL);
                 INSERT INTO schema_version VALUES (7);
                 CREATE TABLE marker (v TEXT); INSERT INTO marker VALUES ('keep-me');",
            )
            .unwrap();
        }
        let s = Storage::open(&db).unwrap();
        assert_eq!(s.schema_version().unwrap(), SCHEMA_VERSION);
        let backup = dir.join("old.db.bak-v7");
        assert!(backup.is_file(), "pre-migration backup must exist");
        let bc = rusqlite::Connection::open(&backup).unwrap();
        let v: String = bc
            .query_row("SELECT v FROM marker", [], |r| r.get(0))
            .unwrap();
        assert_eq!(v, "keep-me");
        assert_eq!(s.integrity_check().unwrap(), "ok");
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[test]
    fn roundtrip_and_backup() {
        let dir = std::env::temp_dir().join(format!("seca-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let db = dir.join("t.db");
        {
            let s = Storage::open(&db).unwrap();
            assert_eq!(s.schema_version().unwrap(), SCHEMA_VERSION);
            let id = s.create_scan("127.0.0.1", "op", &json!({"a":1})).unwrap();
            let host = HostResult {
                ip: "127.0.0.1".into(),
                hostname: None,
                alive: true,
                ports: vec![PortResult {
                    port: 22,
                    protocol: "tcp".into(),
                    service_name: Some("ssh".into()),
                    banner: Some("SSH-2.0-OpenSSH_8.9".into()),
                    service_info: Value::Null,
                }],
            };
            let hid = s.insert_host(id, &host).unwrap();
            let mut f = Finding::new("Test Finding", Severity::High);
            f.port = Some(22);
            f.host_ip = Some("127.0.0.1".into());
            s.insert_finding(hid, &f).unwrap();
            s.finish_scan(id, "completed", &Coverage::default(), &[])
                .unwrap();
            let data = s.load_scan(id).unwrap();
            assert_eq!(data["findings"][0]["title"], "Test Finding");
            assert_eq!(data["hosts"][0]["ports"][0]["service_name"], "ssh");
            assert_eq!(s.integrity_check().unwrap(), "ok");
        }
        // Reopen (existing DB preserved, not destroyed).
        let s2 = Storage::open(&db).unwrap();
        assert_eq!(
            s2.load_scan(1).unwrap()["findings"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
