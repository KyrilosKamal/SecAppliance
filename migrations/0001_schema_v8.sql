-- Schema v8 (reference; authoritative DDL in crates/secappliance-storage/src/lib.rs)
CREATE TABLE IF NOT EXISTS scans (id INTEGER PRIMARY KEY AUTOINCREMENT,
        target_range TEXT NOT NULL, status TEXT NOT NULL, start_time TEXT NOT NULL,
        end_time TEXT, operator TEXT, scope_json TEXT, notes_json TEXT,
        coverage_json TEXT, enrichment_status_json TEXT);
CREATE TABLE IF NOT EXISTS hosts (id INTEGER PRIMARY KEY AUTOINCREMENT,
        scan_id INTEGER NOT NULL, ip_address TEXT NOT NULL, is_alive BOOLEAN NOT NULL,
        hostname TEXT, FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE);
CREATE TABLE IF NOT EXISTS ports (id INTEGER PRIMARY KEY AUTOINCREMENT,
        host_id INTEGER NOT NULL, port_number INTEGER NOT NULL, protocol TEXT NOT NULL,
        service_name TEXT, banner TEXT, service_info TEXT,
        FOREIGN KEY (host_id) REFERENCES hosts(id) ON DELETE CASCADE);
CREATE TABLE IF NOT EXISTS vulnerabilities (id INTEGER PRIMARY KEY AUTOINCREMENT,
        host_id INTEGER NOT NULL, title TEXT NOT NULL, severity TEXT NOT NULL,
        description TEXT, remediation TEXT, port INTEGER, protocol TEXT,
        target_host TEXT, target_ip TEXT, target_url TEXT, original_url TEXT, final_url TEXT,
        FOREIGN KEY (host_id) REFERENCES hosts(id) ON DELETE CASCADE);
CREATE TABLE IF NOT EXISTS active_connections (id INTEGER PRIMARY KEY AUTOINCREMENT,
        scan_id INTEGER NOT NULL, local_address TEXT NOT NULL, remote_address TEXT NOT NULL,
        remote_classification TEXT NOT NULL, pid INTEGER, process_name TEXT, status TEXT,
        collection_status TEXT DEFAULT 'success', timestamp TEXT NOT NULL, host_id INTEGER,
        FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE);
CREATE TABLE IF NOT EXISTS derived_ports (id INTEGER PRIMARY KEY AUTOINCREMENT,
        scan_id INTEGER NOT NULL, ip_address TEXT NOT NULL, port INTEGER NOT NULL,
        service_name TEXT, timestamp TEXT NOT NULL,
        FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE);
CREATE TABLE IF NOT EXISTS cve_cache (banner_key TEXT PRIMARY KEY,
        results_json TEXT NOT NULL, timestamp TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS online_cves (id INTEGER PRIMARY KEY AUTOINCREMENT,
        host_id INTEGER NOT NULL, cve_id TEXT NOT NULL, summary TEXT, severity TEXT,
        cvss_score REAL, match_type TEXT, confidence TEXT, kev INTEGER, kev_date_added TEXT,
        epss_score REAL, epss_percentile REAL, timestamp TEXT NOT NULL,
        FOREIGN KEY (host_id) REFERENCES hosts(id) ON DELETE CASCADE);
CREATE TABLE IF NOT EXISTS schema_version (version INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS idx_hosts_scan_ip ON hosts(scan_id, ip_address);
CREATE INDEX IF NOT EXISTS idx_ports_host_id ON ports(host_id);
CREATE INDEX IF NOT EXISTS idx_vulnerabilities_host_id ON vulnerabilities(host_id);
CREATE INDEX IF NOT EXISTS idx_active_connections_scan_id ON active_connections(scan_id);
CREATE INDEX IF NOT EXISTS idx_derived_ports_scan_id ON derived_ports(scan_id);
CREATE INDEX IF NOT EXISTS idx_online_cves_host_id ON online_cves(host_id);
CREATE INDEX IF NOT EXISTS idx_active_connections_host_id ON active_connections(host_id);
