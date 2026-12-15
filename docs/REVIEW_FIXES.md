# Code Review Fix Log

### Audit-7 FIND-06/FIND-07 — all TLS backends + writer cleanup
- Files: core/web_scanner.py, core/network_scanner.py,
  tests/test_audit7_find06_07.py
- Status: fixed
- Change: check_ssl assesses each validated address independently
  (cert, verified handshake, protocol, cipher; per-peer attribution;
  unassessed backend = not-tested limitation); scan_port closes its
  writer in finally.
- Verification: two-backend (good + expired) test, unassessed-backend
  limitation test, cancellation-close test, CLI integration test.

### Audit-7 FIND-04 — hostname identity preserved
- Files: core/web_scanner.py, tests/test_audit7_find04.py
- Status: fixed
- Change: scan_targets derives web identity from the approved
  hostname->addresses mapping; scan_host pins to the row IP while
  Host/SNI/cert verification use the hostname; initial fetch uses the
  preserved validated endpoint instead of re-resolving.
- Verification: HTTP vhost + TLS SNI/cert + reverse-DNS-not-substituted
  + CLI localhost integration tests.

### Audit-7 FIND-03/FIND-05 — redirect rebinding + mapped exclusions
- Files: core/web_scanner.py, utils/scope.py, main.py,
  tests/test_audit7_find03_05.py
- Status: fixed
- Change: approved address set per hostname preserved and enforced on
  initial fetch, redirect hops and final-endpoint TLS scope; scope
  helpers unwrap IPv4-mapped/6to4 addresses and mapped networks before
  exclusion/internal/count comparisons.
- Verification: tests/test_audit7_find03_05.py (unit + loopback
  redirect + CLI integration, all formats, --fail-on).

### scan_id may be unbound in the except block
- File: main.py:156-192
- Status: fixed
- Change: Initialized `scan_id = None` before the `try` and guarded `update_scan_status(..., "failed")` with `if scan_id is not None`.
- Verification: `python3 -m py_compile main.py` -> OK; no tests directory present, `pytest` not run.

### CIDR expansion is uncapped (materializes every host)
- Files: core/network_scanner.py, main.py
- Status: fixed
- Change:
  - `NetworkScanner.__init__` gains `force: bool = False`; `main.py` gains a `--force` boolean option (default False) passed explicitly to the scanner.
  - New `_validate_target_sizes()` rejects any target whose prefix length is `< 16` unless `force` is set. Message includes prefix, address count, and the `--force` suggestion.
  - Expansion replaced by two generators: `_iter_hosts()` (yields `str(ip)` per target) and `_iter_work_items()` (yields `(callable, args)` pairs). `scan_targets()` now pulls batches with `itertools.islice(work_iter, batch_size)`; progress total is `None` (indeterminate) because the item count is no longer known up front.
  - `_iter_hosts()` deduplicates by target string only. Behaviour change: overlapping CIDR ranges (e.g. `10.0.0.0/24 10.0.0.0/25`) can now yield the same host twice; previously a global IP set deduplicated them. Exact IP-level dedup requires materializing the set, which conflicts with streaming.
  - `--force` still streams: no list/set of hosts is built anywhere in the path.
  - Downstream consumers: the only consumer was `work_items` (used `len()` and slicing only). Batching logic, port range handling, and `active_connections` fabrication were left untouched.
- Verification:
  - `python3 -m py_compile main.py core/network_scanner.py` -> OK.
  - `uv run --no-project --python 3.13 --with rich --with psutil --with colorama --with aiosqlite python3 - <<'PY' ... PY` (snippet, no live scan):
    - `/24` -> `1) /24 count: 254 first/last: 192.168.1.1 192.168.1.254`
    - `/8` without force -> `Target '10.0.0.0/8' is a /8 range with 16777214 addresses, which exceeds the /16 limit. Pass --force to scan ranges larger than /16.`
    - `/8` with force -> `3) generator: True | first 3: ['10.0.0.1', '10.0.0.2', '10.0.0.3']`
    - work items -> `4) work-item generator: True | fn is scan_host: True | args: ('10.0.0.1', 1, [80])`
  - `python3 main.py scan --help` shows `--force  Allow scanning CIDR ranges larger than /16 (hosts are streamed, not materialized).`
  - No tests directory present, `pytest` not run.

### Web scan is a silent no-op for CIDR targets
- File: core/web_scanner.py
- Status: fixed
- Approach: B (DB-driven discovery). `scan_targets` now calls `self.db.get_hosts(scan_id)` and scans each stored `ip_address`, instead of passing the raw target string to `scan_host`. Chosen because the network scanner already stores per-host resolved IPs (`add_host(scan_id, ip, ...)`), `scan_id` is already threaded from `main.py`, and no second CIDR parser or duplicate `/16` cap is needed. No schema, `main.py`, `network_scanner.py` or `database.py` changes.
- Change:
  - `scan_targets`: raises `ValueError("scan_id is required for web scanning")` when `scan_id is None` (failing loud; the silent no-op was the bug).
  - Replaced the `for target in targets` loop with `hosts = await self.db.get_hosts(scan_id)`; empty result logs `No hosts stored for scan {scan_id}; nothing to web-scan.` at warning level and returns.
  - `targets` parameter kept for API compatibility; docstring notes it is no longer used for discovery.
  - `scan_host` unchanged: its "Host ... not found in database" warning stays as a defensive check.
  - TLS probing, header checks, and vulnerability recording unchanged (issues #9, #10).
- Behaviour change: web scanning is now DB-driven, so hosts must have been stored by the network scan. For the reported CIDR case this is exactly the fix; for single-IP targets the same IP is stored by the network scan, so results are unchanged.
- Verification:
  - `python3 -m py_compile core/web_scanner.py` -> OK.
  - In-memory SQLite via `DatabaseManager(":memory:")`, 3 hosts added, `WebScanner.scan_host` monkeypatched to record calls (`uv run --no-project --python 3.13 --with rich --with psutil --with colorama --with aiohttp --with aiosqlite python3 -u /tmp/opencode/verify_ws.py`):
    ```
    [1] CIDR target -> 3 calls: [('192.168.1.1', 1), ('192.168.1.2', 1), ('192.168.1.3', 1)]
    [2] scan_id=None -> ValueError: scan_id is required for web scanning
    [3] empty scan -> 0 scan_host calls, warning: No hosts stored for scan 2; nothing to web-scan.
    ALL CHECKS PASSED
    ```
  - No HTTP/TLS traffic sent (`self.session` was a bare object sentinel; `scan_host` was replaced).
  - No tests directory present, `pytest` not run.

### WinRM sends NTLM credentials over plaintext HTTP
- Files: core/remote_collector.py, core/network_scanner.py, main.py
- Status: fixed
- Endpoint policy: `https://<host>:5986/wsman` by default; `http://<host>:5985/wsman` only when the new `--allow-insecure-winrm-http` flag is set (default False). `--accept-invalid-certs` still controls TLS trust only and never enables HTTP.
- Change:
  - `RemoteCollector.__init__` gains `allow_insecure_winrm_http: bool = False`; `NetworkScanner.__init__` gains the same parameter and passes it at the `RemoteCollector(...)` construction site; `main.py` adds the `--allow-insecure-winrm-http` typer option and threads it to `NetworkScanner(...)`.
  - `_collect_winrm` builds an explicit endpoint URL and passes it as the `winrm.Session` target. `winrm.Session` derives scheme/port from the URL, so this forces HTTPS 5986 without a pywinrm upgrade (`Protocol` has no `run_ps`, so `Session` must stay).
  - Plaintext mode logs a WARNING naming the exposure and the flag, mirroring the SSH host-key error style.
  - `server_cert_validation = 'ignore' if self.accept_invalid_certs else 'validate'` unchanged; no other `'ignore'` added.
  - `run_ps` TypeError fix, landed in the same change: the call passed `operation_timeout_sec`/`read_timeout_sec` to `session.run_ps()`, whose signature is `run_ps(self, script)` in pywinrm 0.4.3 and 0.5.0. That raised `TypeError`, was swallowed by the broad `except`, and made WinRM collection always fail. The timeouts now go to the `winrm.Session(...)` constructor (forwarded to `Protocol`), and `session.run_ps(ps_script)` is called with no kwargs. Fixing HTTPS alone would have left WinRM broken; fixing run_ps alone would have activated the plaintext credential leak. Both had to land together.
  - SSH branch untouched.
- Backward compatibility: Windows hosts with only HTTP WinRM (5985) now fail unless `--allow-insecure-winrm-http` is passed. Under the old code this path already failed (run_ps TypeError), so no working deployment regresses.
- Process note: the 2-file limit was waived by the human after investigation because threading the flag requires `main.py` -> `core/network_scanner.py` (RemoteCollector construction site) -> `core/remote_collector.py`. Three files, no fourth file or config module touched.
- Verification:
  - `python3 -m py_compile main.py core/network_scanner.py core/remote_collector.py` -> OK.
  - Monkeypatched `winrm.Session` (no live WinRM target):
    ```
    [1] default endpoint: https://10.0.0.5:5986/wsman | timeouts: 30/35 | run_ps kwargs: {}
    [2] insecure endpoint: http://10.0.0.5:5985/wsman | warning: WinRM on 10.0.0.5 uses plaintext HTTP port 5985: NTLM credentials are sent unencrypted. Drop --allow-insecure-winrm-http to use HTTPS on port 5986.
    [3] accept-invalid-certs only -> endpoint: https://10.0.0.5:5986/wsman, validation: ignore
    [4] both flags -> endpoint: http://10.0.0.5:5985/wsman, validation: ignore
    ALL CHECKS PASSED
    ```
  - `python3 main.py scan --help` lists `--allow-insecure-winrm-http` with the approved help text.
  - Only one `winrm.Session` construction exists in the repo (`core/remote_collector.py:121`).
  - No tests directory present, `pytest` not run.

### Fabricated open-port rows presented as observed active connections
- Files: core/database.py, core/network_scanner.py, core/report_generator.py, reporting/templates/executive_report.html
- Status: fixed
- Approach: Option A — new `derived_ports` table instead of `collection_status="derived"` inside `active_connections`.
- Rationale:
  - Provenance is expressed in the schema, not in an overloaded status string. `active_connections` now means observed connections only.
  - `collection_status="derived"` would have tripped `report_generator.py:165` (`if any(row[6] != "success" for row in rows): collection_status = "failed"`), turning every healthy scan with derived data into a "failed" banner. That line is untouched here.
  - `DatabaseManager.get_active_connections` (currently dead code) selects rows with no status filter; keeping derived rows out of the table removes the trap for the next caller.
- Changes:
  - `core/database.py`: `CREATE TABLE IF NOT EXISTS derived_ports` (scan_id, ip_address, port, service_name, timestamp, FK to scans with ON DELETE CASCADE) in `initialize_tables`; `add_derived_ports(scan_id, rows)` (single `executemany`, `timestamp = datetime.now(timezone.utc).isoformat()`); `get_derived_ports(scan_id)` ordered by `ip_address, port`. `add_active_connections`, the N/A placeholder block, and `get_active_connections` unchanged.
  - `core/network_scanner.py`: the fabrication block in `collect_and_store_active_connections` now builds `{ip_address, port, service_name}` rows from `db.get_ports(scan_id)` and calls `db.add_derived_ports(...)`; no dicts are appended to `connections` any more. The subsequent `db.add_active_connections(scan_id, connections, status)` call and its arguments are unchanged. Trigger condition and scan-wide scope untouched.
  - `core/report_generator.py`: new `_get_derived_ports_data(scan_id)`; `"derived_ports"` key added to `_prepare_template_data`; `"active_connections"`, `"connection_status"`, the line-165 success filter, and all KPIs unchanged.
  - `reporting/templates/executive_report.html`: new section "Derived Ports (not observed traffic)" after the Active Connections section, with the provenance note, IP / Port / Service / Timestamp columns, and an always-visible "No derived port data." empty state. Existing `traffic-details` / `traffic-container` / `traffic-table` / `no-traffic-container` / `no-traffic-text` classes reused; `style.css` untouched.
- Migration: table creation only (`CREATE TABLE IF NOT EXISTS`), applied on the next startup because `initialize_tables` runs then. No `ALTER TABLE`, no backfill. Historical scans keep their old fabricated `active_connections` rows until those scans age out; documented, not rewritten.
- Placeholder check: empty `connections` + `status="success"` does NOT create a misleading placeholder — `add_active_connections` inserts the N/A row only when `status != "success"` (`core/database.py:404`). Empty + success stores nothing, and the report falls back to `connection_status="no_data"` / "No active connections detected."
- Verification:
  - `python3 -m py_compile core/database.py core/network_scanner.py core/report_generator.py` -> OK.
  - In-memory `DatabaseManager(":memory:")`, 2 hosts with 3 ports, `get_active_connections` monkeypatched to return `[]`, `collect_and_store_active_connections(scan_id, "127.0.0.1")`:
    ```
    [1] active_connections fabricated-success rows: 0 (expected 0)
    [2] derived_ports ordered: [('10.0.0.10', 22), ('10.0.0.10', 443), ('10.0.0.2', 80)]
    [3] report data keys ok; connection_status=no_data
    [4] rendered HTML contains title, note, and derived rows
    [5] empty derived state renders 'No derived port data.'
    [6] total_open_ports unchanged: 3
    ALL CHECKS PASSED
    ```
  - No real scan, no network access. No tests directory present, `pytest` not run.
- Process note: the 2-file limit was waived by the human after investigation. Four files, all inside the approved list; `main.py`, `core/remote_collector.py`, `core/web_scanner.py`, `reporting/templates/style.css` untouched.

### CVE findings excluded from risk score, totals, and breakdown
- Files: core/report_generator.py, reporting/templates/executive_report.html
- Status: fixed
- Root cause: `cve_findings` (built from `get_vulns_for_service` over `port_data`) was appended after `total_vulnerabilities`, `vuln_counts`, and `all_severities` were computed. Only `vulnerabilities_by_host` and port-signature `recommendations` fed the score. A CRITICAL Apache 2.4.49 / vsftpd 2.3.4 finding therefore scored 0, the KPI read "Total Vulnerabilities: 0", and the template's `{% else %}` branch printed "No Vulnerabilities Found — Excellent Security Posture" above a CRITICAL CVE table.
- Changes:
  - `core/report_generator.py`: the CVE/recommendation block now runs before the counts. `total_vulnerabilities = len(flat_vulnerabilities) + len(cve_findings)`; the `vuln_counts` loop iterates `flat_vulnerabilities + cve_findings` with `(severity or "INFO").strip().upper()` and keeps the INFO fallback; breakdown percentages use the combined denominator; `all_severities` appends `cve["severity"].upper()` for every CVE, then the existing recommendation severities. Weights (`CRITICAL 15 / HIGH 8 / MEDIUM 4 / LOW 1 / INFO 0.5`, ×1.5 cap 100) and grade thresholds are unchanged. `cve_findings` fields, CVE table data, and recommendation logic untouched.
  - `reporting/templates/executive_report.html`: the banner branch changed from `{% else %}` to `{% elif total_vulnerabilities == 0 %}`. The Technical Findings section stays gated on `{% if vulnerabilities_by_host %}`. A CVE-only scan therefore renders neither an empty findings section nor the "Excellent Security Posture" banner.
- Dedup decision: no dedupe. `cve_findings` is built per `port_data` row (one per host per port), and the CVE table renders one row per entry, so counting once per affected host/port match keeps the KPI and the table identical. The two sources are disjoint by construction — the `vulnerabilities` table has no CVE column and is written only by `core/web_scanner.py` header/SSL checks, so there is no stable key to dedupe against and no double-count today.
- Breakdown decision: CVEs merge into the existing five severity buckets (`CRITICAL, HIGH, MEDIUM, LOW, INFO`). No `"cve"` key added; the shape `{count, percentage, color}` is unchanged. `vulnerability_breakdown` has no template or Python consumer today, so the denominators change without breaking anything.
- Behaviour change: `risk_level`, `risk_grade`, `risk_score`, `risk_percentage`, and `total_vulnerabilities` will change for any existing scan that has CVE matches. That is the intended correction — the previous grade ignored those findings. Scans with no CVE matches are unchanged.
- Verification (in-memory SQLite, no network):
  ```
  [A] total=0 risk=0 grade=A level=Low banner present: PASS
  [B] CVEs=['CVE-2011-2523', 'CVE-2016-6662', 'CVE-2021-41773'] total=3 score=57 grade=C level=Medium, banner absent, table rows=3: PASS
  [C] total=3 counts={'CRITICAL': 0, 'HIGH': 2, 'MEDIUM': 0, 'LOW': 1, 'INFO': 0} percentages sum=100.0 score=25: PASS
  [keys] template data keys unchanged: PASS
  ALL CHECKS PASSED
  ```
  - Scenario A: 0 web vulns, 0 CVE matches -> total 0, score 0, grade A, "No Vulnerabilities Found" rendered.
  - Scenario B: 0 web vulns, 2 CRITICAL + 1 HIGH CVE -> total_score 38 before ×1.5, score 57, grade C, level Medium; banner absent; CVE table row count 3 equals `len(cve_findings)`.
  - Scenario C: web HIGH + web LOW + CVE HIGH -> total 3, HIGH bucket 2, LOW bucket 1, percentages sum 100.0, score 25.
  - `python3 -m py_compile core/report_generator.py` -> OK.
  - No tests directory present, `pytest` not run.

### Scan duration mixes naive-UTC start with local `datetime.now()` fallback
- Files: core/report_generator.py
- Status: fixed
- Phase 1 findings:
  - `scans` schema: `start_time TEXT NOT NULL`, `end_time TEXT` (core/database.py:46-54).
  - `create_scan` stores `datetime.utcnow().isoformat()` — naive UTC, no offset suffix (core/database.py, `create_scan`).
  - `update_scan_status` stores `datetime.utcnow().isoformat()` when `end_time` is not passed — same naive UTC format (core/database.py, `update_scan_status`).
  - The report reads both via `_get_scan_data` -> `db.get_scan` (core/report_generator.py `_get_scan_data`). There is no `completed_at` column.
  - Duration was computed in Python, not the template: `scan_start`/`scan_end` parsed with `datetime.fromisoformat(...)`, `scan_end` falling back to `datetime.now()` (naive local) when `end_time` was NULL, then `scan_end - scan_start`. The template only renders `"scan_duration"`.
  - `datetime.utcnow()` occurrences in report_generator.py: none. The only scan-duration time read was the local `datetime.now()` fallback. Other `datetime.now()` calls (report timestamp, generated-date, filename stamp) are display-only and out of scope.
- Changes (one block, core/report_generator.py):
  - Parsed timestamps get `tzinfo=timezone.utc` attached when naive; both sides are then converted with `astimezone(timezone.utc)` before subtraction, so the result never depends on the host's local timezone.
  - The `datetime.now()` local fallback is gone. When `start_time`/`end_time` is missing or unparseable, `scan_duration` is `"N/A"` and a warning is logged, instead of emitting a duration shifted by the local UTC offset.
  - Display format unchanged: `HH:MM:SS` when hours > 0, otherwise `MM:SS`. Template untouched.
  - Spec note: Phase 2 items 2 and 4 conflict (aware `now()` fallback vs. `"N/A"` on missing timestamps). Resolved in favour of item 4 / the verification block — a missing end time means "not finished", not "finished now", so `"N/A"` is reported. No in-progress sentinel string was introduced.
- Behaviour change: scan durations on non-UTC hosts are now correct; previously an unfinished scan (or a timestamp with an offset) produced a duration shifted by the host's local UTC offset. Scans that completed normally and ran on a UTC host are unchanged. In-progress scans now show `N/A` instead of an elapsed-so-far value.
- Verification (in-memory SQLite, no network, run under two host timezones):
  ```
  --- TZ=UTC ---
  [UTC] start=2026-11-08T09:47:38.281209 end=2026-11-08T09:49:08.281209 -> 01:30 (TZ=UTC): PASS
  [TZ] aware+09:00=01:30 mixed-aware=01:30 naive-utc=01:30 (TZ=UTC): PASS
  [missing] no end_time -> N/A, bad start -> N/A: PASS
  ALL CHECKS PASSED
  --- TZ=Asia/Tokyo ---
  [UTC] start=2026-11-08T09:47:38.425014 end=2026-11-08T09:49:08.425014 -> 01:30 (TZ=Asia/Tokyo): PASS
  [TZ] aware+09:00=01:30 mixed-aware=01:30 naive-utc=01:30 (TZ=Asia/Tokyo): PASS
  [missing] no end_time -> N/A, bad start -> N/A: PASS
  ALL CHECKS PASSED
  ```
  - Scenario UTC: naive-UTC start plus an explicit end exactly 90 s later -> `"01:30"` under both host timezones.
  - Scenario tz-awareness: timestamps carrying `+09:00` offsets, and a mixed naive-start/aware-end pair for the same instant, both yield `"01:30"`; a naive-UTC pair on a `Asia/Tokyo` host is still `"01:30"` (previously shifted by 9 h on the fallback path). Identical output under `TZ=UTC` and `TZ=Asia/Tokyo` proves the computation is host-independent.
  - Scenario missing end_time: `scan_duration == "N/A"`; an unparseable `start_time` also yields `"N/A"` rather than a bogus number.
  - `python3 -m py_compile core/report_generator.py` -> OK.
  - No tests directory present, `pytest` not run.

### Active connection rows report the report-generation time, not the observation time
- Files: core/report_generator.py
- Status: fixed
- Phase 1 findings:
  - SELECT (core/report_generator.py:146) listed 7 columns: `local_address, remote_address, remote_classification, pid, process_name, status, collection_status`. `timestamp` was not selected.
  - Dict assembly (lines 150-161): `"timestamp"` was set from `datetime.now().strftime("%Y-%m-%d %H:%M:%S")` — the moment the report was built, for every row.
  - Success filter was (and still is) `row[6] == "success"` — index 6 was `collection_status`.
  - Banner-state derivation (lines 163-168) derives `collection_status` from the same rows: any non-success row -> `"failed"`, no rows -> `"no_data"`, else `"success"`.
  - `active_connections` schema (core/database.py:110-121): `status TEXT`, `collection_status TEXT DEFAULT 'success'`, `timestamp TEXT NOT NULL`.
  - `add_active_connections` (core/database.py:383) writes one `timestamp = datetime.utcnow().isoformat()` per call — a real naive-UTC ISO string shared by every row of that collection.
  - Placeholder block (core/database.py:417-428): inserted only when `connections` is empty and `status != "success"`, with `local_address='N/A', remote_address='N/A', remote_classification='N/A', pid=0, process_name='N/A', status='N/A', timestamp=<real utcnow ISO>, collection_status=<status>` i.e. `"failed"` or `"skipped"`, never `"success"`. Since the report filters on `collection_status == "success"`, the placeholder is excluded. No status value can produce a success-labelled placeholder — no issue #5 regression.
  - Template renders it raw as `<td>{{ conn.timestamp }}</td>` (reporting/templates/executive_report.html:280 with adjacent columns; no filter, no formatting).
  - Python consumers of the report's `"timestamp"` key: template only. `core/database.py:499` and `:666` read `timestamp` into their own dicts (`get_derived_ports`, `get_active_connections`) and are not consumers of this data.
- Changes (core/report_generator.py only):
  - SELECT gains `timestamp` as the last column.
  - `"timestamp"` now takes the stored value: `row[7] if row[7] and row[7] != "N/A" else "N/A"`.
  - Index note: `timestamp` was appended at the end of the column list, so `collection_status` stays at `row[6]` and the success filter plus banner-state logic are unchanged. `timestamp` is the only new index (`row[7]`).
  - Filter, banner derivation, and all other dict fields untouched. No reformatting of the stored string. Template untouched.
- Behaviour change: historical reports now show the observation timestamp instead of the report-generation time. Reports generated from a scan whose connections were collected earlier now display that collection time; previously every row showed the time the report was built.
- Verification (in-memory SQLite, no network):
  ```
  [real] rows=2 timestamp='2024-01-01T00:00:00' report_gen_time='2026-11-08T11:52:23.222021' differ=True status=success: PASS
  [render] stored timestamp present in HTML, report-gen time absent: PASS
  [empty] rows=0 status=no_data: PASS
  [placeholder] db_row=('N/A', 'N/A', 'failed', '2026-11-08T09:52:23.226315') report_rows=0 status=failed: PASS (no #5 regression)
  [n/a] literal 'N/A' timestamp -> 'N/A': PASS
  ALL CHECKS PASSED
  ```
  - Scenario real rows: 2 connections stored with `timestamp='2024-01-01T00:00:00'` both returned that exact string; it differs from `datetime.now().isoformat()` at report time. Rendered HTML contains the stored string and not the report-generation time.
  - Scenario empty result: 0 rows returned, `active_connections == []`, collection status `"no_data"`; no rows invented.
  - Scenario placeholder: `add_active_connections(scan_id, [], status="failed")` writes the `N/A` row with `collection_status='failed'`; the report returns 0 rows and status `"failed"`. Placeholder still excluded — no regression.
  - Extra: a literal `'N/A'` timestamp renders as `"N/A"` rather than an empty cell.
  - `python3 -m py_compile core/report_generator.py` -> OK.
  - No tests directory present, `pytest` not run.

### Inverted Server header check and HSTS checked on plain HTTP
- Files: config/signatures.json, core/web_scanner.py
- Status: fixed
- Root cause:
  - `WebScanner.check_headers` (`core/web_scanner.py:115-131`) had a single condition, `if header_name not in headers:`, so every entry in `signatures.json["headers"]` fired only when the header was ABSENT. The Server signature describes disclosure ("Server header reveals potentially sensitive information about the web server technology and version"), so a hardened server that hides `Server` was reported and an exposing server was not. Inverted.
  - The same loop had no `is_https` gate, so `Strict-Transport-Security` was evaluated on port 80 responses. Missing HSTS is expected on plain HTTP, so every HTTP-only service produced a false `Medium` finding.
- Design: data-driven expectation flags on the signature entries instead of hardcoding a header name in the loop.
  - `"type": "present" | "absent"` — `"absent"` is the code default (`header_info.get("type", "absent")`), so an entry that omits the field keeps the original missing-header behaviour.
  - `"https_only": true | false` — explicit on every entry; only `Strict-Transport-Security` is `true`.
  - Field order in each header dict: `name, type, https_only, severity, description, remediation`. No other array touched, no reformatting.
- Changes:
  - `config/signatures.json`: `Server` -> `"type": "present", "https_only": false`; `Strict-Transport-Security` -> `"type": "absent", "https_only": true`; `X-Frame-Options`, `X-Content-Type-Options`, `Content-Security-Policy` -> `"type": "absent", "https_only": false`. 10 inserted lines, 0 modified, 0 removed.
  - `core/web_scanner.py`: the loop now skips `https_only` entries when `is_https` is false, computes `expectation`/`is_present`/`is_finding`, continues when the expectation is met, and labels the finding `"present_header"` or `"missing_header"` from the expectation. That label is used in both the `"type"` key and the dedup key `f"{finding_type}_{header_name}"`. The `check_headers` docstring now reads "Header security findings (present-when-harmful or absent-when-required)." Severity, description, remediation, port/protocol fields, the generic exception handler, `check_ssl`, `scan_host`, and the INSERT are untouched.
  - No new severity, description, remediation, or title strings. Server's existing text was already worded for the present case; HSTS's for the absent case.
  - No key collision: `ssl_errors` entries also carry `"type"`, but that is a separate array read only by `check_ssl`'s `_add_ssl_finding` (`s["type"] == error_type`) — different namespace, no shared lookup.
- Behaviour change:
  - A server that hides `Server` no longer produces a finding; a server that discloses it now produces one `Low` finding of type `present_header`.
  - HTTP-only services no longer produce `Strict-Transport-Security` findings. HTTPS services still do when HSTS is missing.
  - `X-Frame-Options`, `X-Content-Type-Options`, and `Content-Security-Policy` are unchanged: still flagged only when absent, on both HTTP and HTTPS.
  - The in-memory `"type"` label for Server findings changes from `missing_header` to `present_header`. `"type"` is not persisted (the INSERT stores host_id, title, severity, description, remediation, port, protocol), so only dedup keys and log output are affected. Stored titles remain the header name plus port context, e.g. `Server on Port 443/HTTPS`.
- Historical DB note: no migration required — no schema change, no new column, no new key read from the database. Rows written by the old inverted logic stay in existing databases and remain inaccurate (false HSTS positives on HTTP-only hosts, missing Server-exposure findings) until those hosts are rescanned. Documented, not a blocker.
- Known limitation: `is_https` is port-based (`core/web_scanner.py:272`, `port in [443, 8443]`), not a TLS probe. TLS served on any other port will not get HSTS checked, and a plain-HTTP service on 443 is still treated as HTTPS. Deferred to issue #10.
- Verification (no live network; `self.session` replaced with a fake exposing `.get()` returning an async context manager with `.headers`, which is the only surface `check_headers` uses):
  ```
  [1 hardened HTTPS] []
  [2 exposing HTTPS] [('present_header', 'Server')]
  [2b exposing HTTPS + no HSTS] [('missing_header', 'Strict-Transport-Security'), ('present_header', 'Server')]
  [3 HTTP-only] []
  [4 HTTPS missing HSTS, Server disclosed] [('missing_header', 'Strict-Transport-Security'), ('present_header', 'Server')]
  [4b HTTPS missing HSTS only] [('missing_header', 'Strict-Transport-Security')]
  no Server missing_header findings, no present_header for absent-check headers: PASS
  [5 empty headers, HTTP] [('missing_header', 'X-Frame-Options'), ('missing_header', 'X-Content-Type-Options'), ('missing_header', 'Content-Security-Policy')]
  ALL CHECKS PASSED
  ```
  - Scenario 1 (hardened HTTPS: CSP, XFO, XCTO, HSTS present, no Server): zero findings. Server absence is no longer a finding.
  - Scenario 2 (HTTPS, `Server: Apache/2.4.49`, all security headers present): exactly one finding, `present_header` / `Server`.
  - Scenario 3 (HTTP-only, CSP/XFO/XCTO present, no HSTS, no Server): zero findings — the HSTS false positive is gone.
  - Scenario 4 (HTTPS, Server disclosed, no HSTS): one HSTS `missing_header` plus one `present_header` / `Server`. Scenario 4b (same, Server withheld): exactly one HSTS finding.
  - Scenario 5 (HTTP, empty headers): only CSP/XFO/XCTO missing — proves the gate removes HSTS alone and leaves the other absent-checks intact.
  - The spec's scenario 2 ("other headers present except HSTS" but "exactly one finding") and scenario 4 ("Server present" but "exactly one HSTS finding") each describe contradictory outcomes, since missing-HSTS-on-HTTPS and disclosed-Server are both genuine findings under the approved design. Both were resolved by isolating one variable per case (2 keeps HSTS, 4b withholds Server) and asserting the interaction explicitly in 2b and 4.
  - `python3 -m py_compile core/web_scanner.py` -> OK. `json.load(config/signatures.json)` -> parses; all five header entries report their `type`/`https_only`.
  - No tests directory present, `pytest` not run.

### Escaped `>` in embedded CSS and risk/severity class names matching no selector
- Files: reporting/templates/executive_report.html
- Status: fixed
- 10a root cause (broken `.report > *` rule):
  - `core/report_generator.py:35-38` builds the Jinja environment with `autoescape=True`. Autoescape is context-blind: it escapes every `{{ ... }}` in a text node, and `<style>` bodies are text nodes. `reporting/templates/style.css:129` contains a child combinator, `.report > *:not(.report-header):not(.report-footer)`, so `>` was written as `&gt;`. HTML entities are not decoded inside a raw-text element (`<style>` is raw text per HTML parsing), so the CSS parser received `&gt;`, the selector was invalid, and the whole rule was silently dropped. Jinja has no "disable autoescape inside `style`" feature; the two sanctioned escapes are `|safe` on the expression or `{% autoescape false %}` around it.
- 10a fix: line 7 `{{ css_content }}` -> `{{ css_content|safe }}`.
  - Why `|safe` and not an Environment change: it is scoped to one variable that is a file read from the local repo (`resource_path("reporting/templates/style.css")`), so it is a trusted asset. Disabling autoescape on the Environment would also leave scan-derived strings (titles, descriptions, banners) unescaped and reintroduce XSS on CVE/banner text. Proven safe by the XSS check below. `{% autoescape false %}` would be an equivalent 2-line change; `|safe` is one token.
- 10b root cause (unstyled badges and tags):
  - The template emitted a redundant prefix plus the variant word: `class="risk-badge risk-{{ risk_level|lower }}"` and `class="severity-tag severity-{{ sev|lower }}"`. `style.css` defines compound selectors `.risk-badge.critical|.high|.medium|.low|.info` (259-275) and `.severity-tag.critical|.high|.medium|.low|.info` (431-443). The emitted variant classes (`risk-critical`, `severity-high`, ...) match none of them. Neither a wildcard nor an attribute nor a descendant selector rescues it: `.risk-badge` / `.severity-tag` base rules still apply (48px transparent square; white text with no background), so the result is invisible rather than merely grey.
  - Mismatch was uniform: all 4 risk variants and all 5 severity variants failed. `.risk-badge.info` (275) is additionally dead — `risk_level` is only ever `Critical|High|Medium|Low` (`core/report_generator.py:295-308`). One dead selector suggests the stylesheet was written for a template version that emitted `risk-badge <severity>`.
  - Why Approach A (template emits the classes CSS expects) over B (rewrite selectors to `.risk-badge.risk-high`):
    - Matches the convention already working in the same two files: template lines 65/71/77/83 emit `kpi-icon hosts|ports|vulns|duration` and `style.css:338-341` defines `.kpi-icon.hosts` — compound base + variant word. `classification-{{ ...|lower }}` (line 273) uses the same model.
    - Smaller diff: 4 one-token deletions vs 10 selector rewrites.
    - B would encode the redundant double-prefix naming into the stylesheet, contradicting the rest of the design system, and would leave `.risk-badge.info` dead.
- Exact change (5 lines, one file, no other line touched):
  ```
  -        {{ css_content }}
  +        {{ css_content|safe }}

  -                    <div class="risk-badge risk-{{ risk_level|lower }}">{{ risk_grade }}</div>
  +                    <div class="risk-badge {{ risk_level|lower }}">{{ risk_grade }}</div>

  -                            <span class="severity-tag severity-{{ rec.severity|lower }}">{{ rec.severity }}</span>
  +                            <span class="severity-tag {{ rec.severity|lower }}">{{ rec.severity }}</span>

  -                            <td><span class="severity-tag severity-{{ cve.severity|lower }}">{{ cve.severity }}</span></td>
  +                            <td><span class="severity-tag {{ cve.severity|lower }}">{{ cve.severity }}</span></td>

  -                            <span class="severity-tag severity-{{ vuln.severity|lower }}">{{ vuln.severity }}</span>
  +                            <span class="severity-tag {{ vuln.severity|lower }}">{{ vuln.severity }}</span>
  ```
  - The four class lines already carried `|lower` before the change; only the redundant `risk-` / `severity-` prefix was removed, so the final strings are exactly `risk-badge {{ risk_level|lower }}` and `severity-tag {{ x|lower }}`.
  - `|lower` behaviour check: every value reaching these expressions is a single alphanumeric word (`Critical|High|Medium|Low` for `risk_level`; `Critical|High|Medium|Low|Info` and uppercase `CRITICAL|HIGH` from `vuln_lookup.CVE_DB` for severities). No value contains punctuation, so `|lower` cannot produce an unmatchable class. (The `N/A` placeholder only appears in `conn.remote_classification`, a different block — see note 2.)
- Verification (no live network, no browser; template rendered in-process with the same `Environment(autoescape=True)` and a representative `template_data` dict; `jinja2 3.1.6`):
  ```
  jinja2 3.1.6
  [10a] '<style>' contains '.report > *' literally, no '&gt;': PASS
  [10b] risk-badge critical / high emitted: PASS
  [10b] severity-tag critical/high/medium/low emitted lowercase (CVE 'CRITICAL'/'HIGH' normalized): PASS
  [10b] no 'risk-*'/'severity-*' prefixed classes, no double-prefix form: PASS
  [xss] scan-derived title escaped as &lt;script&gt;: PASS
  [10a] css_content embedded raw (|safe): '>' and '&' literal in <style>, no &gt;/&amp;: PASS
  ALL CHECKS PASSED
  ```
  - Two renders: `risk_level="Critical"` (grade F) and `risk_level="High"` (grade D). Data covered recommendations `High`/`Medium`, `cve_findings` with uppercase `CRITICAL`/`HIGH`, and `vulnerabilities_by_host` with `High`/`Low`.
  - 10a: the rendered `<style>` block contains the literal selector `.report > *:not(.report-header):not(.report-footer)` and contains neither `&gt;` nor `&amp;`. Both CSS comments with `&` (`/* Enterprise Header & Branding */`, `/* Active Traffic & Socket Mapping Section */`) now arrive intact instead of `&amp;` — cosmetic, but confirms the block is no longer entity-escaped.
  - 10b: `class="risk-badge critical"` and `class="risk-badge high"` present; `class="severity-tag critical|high|medium|low"` present in both renders, with CVE severities supplied uppercase and normalized by `|lower`. No `risk-critical`, `risk-high`, `severity-critical`, `severity-high`, `risk-badge risk-`, or `severity-tag severity-` in the rendered markup.
  - Prefixed-class assertion scope: the first run of the check failed on `severity-critical` inside the rendered document. That was the check's fault, not the template's — the inlined stylesheet legitimately contains the CSS custom property `--severity-critical` and the selectors `.risk-badge.critical`/`.severity-tag.critical`, so the substring exists in the `<style>` block even though no element carries a `severity-critical` class. The assertion was narrowed to markup (style block stripped) to test class attributes, which is what the issue is about.
  - XSS check: `|safe` applied only to `css_content`; a vulnerability title of `<script>alert(1)</script>` still renders as `&lt;script&gt;alert(1)&lt;/script&gt;`, and raw `<script>` is absent from the markup. Autoescape remains active for all scan-derived text.
  - `py_compile` not applicable (no Python change).
- Behaviour change: the `.report > *` spacing rule starts applying (report sections regain their intended vertical rhythm), risk badges regain their severity background colour, and severity tags regain theirs instead of rendering as white-on-white text.
- Note 1 (historical reports): `core/report_generator.py:380-389` reads `style.css` and embeds it into the template data at generate time; the template inlines it, and there is no `<link rel=stylesheet>` anywhere. Each written report is therefore a snapshot of the CSS and class names at generation time. Reports generated before this fix keep the broken `>` rule and unstyled classes and must be regenerated from the DB to pick up the fix. No report files exist in this checkout (`reports/` absent, `find -name "Report_*.html"` empty), so nothing to regenerate here. DB rows are unaffected — presentation-only bug, no schema or stored string changed.
- Note 2 (latent, out of scope): `reporting/templates/executive_report.html:273` emits `classification-{{ conn.remote_classification|lower }}`, so the `N/A` placeholder produces `classification-n/a`. A slash is not valid in a CSS class token and cannot match `.classification-n-a` (`style.css:632`). Same class of defect, different block. Recommend a separate issue; not touched here.
- Note 3 (out of scope): `.risk-badge.info` (`style.css:275`) remains dead — `risk_level` never takes the value `Info`. Left alone per the no-unrelated-changes rule.

### Shared aiosqlite connection: cross-task rollback silently discards another host's committed rows
- Files: core/database.py, core/network_scanner.py, core/web_scanner.py
- Status: fixed (Option A — single write lock, absorbing the scanner-side commit/rollback)
- Bug (reproduced empirically before the fix):
  - `DatabaseManager` holds exactly one `aiosqlite.Connection` (`database.py` `connect()`), created with default `isolation_level=''` (deferred), no WAL, no `busy_timeout`. One connection therefore means one `sqlite3.Connection` and one shared transaction.
  - `aiosqlite` serialises individual operations on a worker thread, but the *transaction* is not partitioned per task. `commit()` commits, and `rollback()` discards, every task's uncommitted work on that connection.
  - Traced sequence: Task A `add_host` (insert + commit, durable) → Task B `add_port` insert, awaiting its commit → Task A hits a DB error and calls `await self.db.connection.rollback()` → SQLite rolls back the single open transaction, taking B's uncommitted row with it → B's `commit()` then commits an empty transaction and returns success.
  - Result is silent data loss: no exception, no log line. Reproduced with aiosqlite 0.22.1 / sqlite3 3.53.1:
    ```
    [PRE-FIX  raw shared conn, no lock] ports after both tasks: []
    [PRE-FIX  ] VERDICT: B's committed insert was silently discarded (bug reproduced)
    ```
  - Exposure window is widest in `add_active_connections` (N inserts, one commit at the end) and in `web_scanner.scan_host` (multi-row transaction) — any concurrent rollback wipes the whole in-flight batch. The reverse failure also existed: a concurrent commit flushed a half-finished task's rows early, leaving non-deterministic partial data.
  - Trigger rate: a rollback only happens on a DB error in one host while another is mid-transaction, so in practice this surfaces as unexplained missing rows in large scans.
- Why the lock alone was insufficient: an `asyncio.Lock` around the eight write methods does not stop `network_scanner.py` from calling `self.db.connection.rollback()` directly, outside the lock. That call can land inside another task's locked execute→commit window and still destroy its rows. The fix had to absorb the scanner-side `commit()`/`rollback()` as well — which is why this touches three files instead of one.
- Why Option A over B (per-task connections) and C (write queue): A is the only option inside the three-file budget, it cannot introduce `SQLITE_BUSY` because it adds no second connection, and it fixes the mechanism at the point of failure. B is structurally cleaner but needs 4-5 files plus WAL + `busy_timeout`, per-connection `PRAGMA foreign_keys=ON`, idempotent schema init, and it converts silent corruption into a possible new lock-timeout failure mode. C changes the public write API and needs 4 files.
- Change:
  - `core/database.py`:
    - `import asyncio`; `self._write_lock: asyncio.Lock = asyncio.Lock()` in `__init__` (created before `connect()`, not bound to a loop at creation — Python 3.10+ semantics).
    - The eight write methods (`initialize_tables`, `create_scan`, `update_scan_status`, `add_host`, `add_port`, `add_vulnerability`, `add_active_connections`, `add_derived_ports`) now run their existing `try` block inside `async with self._write_lock:`; the existing `commit()` stays inside the `try`, and the `except` now does `await self.connection.rollback()` then `raise`. Callers no longer need to roll back.
    - New public surface: `write_lock` property, `async def commit()`, `async def rollback()` — both acquire the lock themselves. No new write methods; read methods and `close()` untouched; no signature changes.
  - `core/network_scanner.py`: deleted the redundant `await self.db.connection.commit()` in `scan_host` (it committed nothing — every `add_*` already committed) and the caller-side `await self.db.connection.rollback()`. The `except` still logs, so the batch `gather` keeps going. No other logic changed.
  - `core/web_scanner.py`: the raw `INSERT INTO vulnerabilities` loop plus its commit/rollback is now wrapped in `async with self.db.write_lock:` with an inner `try/except → rollback → raise`. It deliberately calls `self.db.connection.commit()`/`rollback()` directly and **not** `self.db.commit()`/`self.db.rollback()` — the helpers re-acquire the same non-reentrant lock and would deadlock. SQL, column list and parameters unchanged; the raw INSERT was not replaced with `add_vulnerability` (that unification is a separate cleanup).
  - Latent-vs-active: web scanning is currently sequential (`scan_targets` is a plain `for` + `await`), so its rollback could not overlap another writer today. It is fixed now so it does not become the identical live bug the moment web scanning is parallelised, and because it was already reaching around `DatabaseManager`.
- Verification:
  - `python3 -m py_compile core/database.py core/network_scanner.py core/web_scanner.py` -> OK. `grep -c 'async with self\._write_lock:' core/database.py` -> 10 (8 methods + 2 helpers).
  - Throwaway script `/tmp/opencode/verify_lock.py` (not committed), run via `PYTHONPATH=. uv run --no-project --python 3.13 --with rich --with psutil --with colorama --with aiosqlite --with jinja2 --with aiohttp --with paramiko --with pywinrm python3`:
    ```
    [PRE-FIX  raw shared conn, no lock] ports after both tasks: []
    [PRE-FIX  ] VERDICT: B's committed insert was silently discarded (bug reproduced)
    [POST-FIX DatabaseManager, lock] 25 concurrent iterations, rows lost: 0
    [POST-FIX ] VERDICT: B's row survived every iteration
    [POST-FIX wide txn  ] active_connections rows: 200 (expected 200)
    [helpers   ] write_lock identity, commit()/rollback() helpers no deadlock: PASS
    [single-task] scan=1 host=1 port=1 rows: hosts=1 ports=1 vulns=1: PASS
    [single-task] get_hosts open_ports_list='22/tcp', get_ports order/fields intact: PASS
    [fk-failure] IntegrityError propagated, no partial row, connection reusable after rollback: PASS
    [smoke     ] report data: hosts=1 ports=2 vulns=1 derived=1 conns=0 conn_status=failed riskscore=6
    [smoke     ] ordering (ports 80,443) and counts unchanged: PASS
    ----------------------------------------------------------------------
    ALL CHECKS PASSED
    ```
    - Race test: Task A `add_port` on a non-existent host id (real FK violation → except path → rollback under the lock) against Task B `add_port` on a valid host, `asyncio.gather`, repeated 25 times. Zero rows lost. The identical shape loses the row on an unlocked shared connection (first line of output).
    - Wide-transaction test: `add_active_connections` with 200 rows concurrently with a failing writer; all 200 rows present.
    - FK-rollback test: an aborted write leaves no partial row, the exception propagates, and the same connection is immediately reusable for a subsequent successful write.
    - Sequential smoke test: in-memory DB, one host, two ports, one vulnerability, one derived-port row, one `skipped` placeholder; `_prepare_template_data` returns unchanged counts and port ordering `[80, 443]`.
  - Grep note (the verification checklist and the web_scanner instruction cannot both be satisfied literally): `self.db.connection.commit()` / `self.db.connection.rollback()` now appear **zero** times in `core/network_scanner.py`. In `core/web_scanner.py` they remain at lines 327 and 329 — inside `async with self.db.write_lock:` (line 302), which is exactly what the web_scanner instruction requires, because the `self.db.commit()`/`rollback()` helpers would deadlock there. `self.db.connection.execute(...)` also remains at `web_scanner.py:270` (a pre-existing read that builds the host lookup) and 320 (the locked insert loop).
- Test-side correction (not a source change): the smoke test first asserted `len(data["active_connections"]) == 1`. That assertion was wrong. `report_generator._get_active_connections_data` filters `if row[6] == "success"`, so the `skipped` placeholder row is intentionally metadata-only: it flips `connection_status` to `"failed"` and never appears as a connection. The test now asserts the placeholder exists in the DB (`get_active_connections(sid)` == 1) while the report lists zero. This filter predates this issue and was not touched.
- Carried-forward constraints:
  - #14 (batch commits) MUST land after this fix. Batched commits widen each write transaction and therefore widen the exposure window; applying #14 first would make the bug worse, not better. After this fix, #14 is a drop-in (its batch method holds the lock for the whole body).
  - #12 (`asyncio.to_thread`) MUST move only the blocking collector calls, never the DB writes. If writes move into threads, the `asyncio.Lock` no longer covers them and Option B (per-task connections) becomes mandatory.
  - `self.semaphore` at `core/network_scanner.py:41` is created and never used — dead code; the only concurrency bound is the batch size. Noted for a future cleanup.
  - `DatabaseManager.add_vulnerability` has zero callers; `web_scanner` writes with a raw INSERT. Unifying them is a separate issue.
  - Rows already silently lost before this fix cannot be recovered; they resurface only on rescan.
  - No migration required — this is a runtime concurrency defect, not a schema or data-format one.

### RemoteCollector.collect_connections blocks the event loop for the whole SSH/WinRM round trip
- File: core/network_scanner.py
- Status: fixed
- Phase 1 findings:
  - Call site: `collect_and_store_active_connections` (line 202). The blocking call was at lines 219-224 — `connections = collector.collect_connections(target, credentials["username"], credentials["password"], credentials["auth_type"])`, called directly inside an `async def`, i.e. on the event loop.
  - Return type: `RemoteCollector.collect_connections` is declared `-> List[Dict[str, Any]]` (`core/remote_collector.py:29`) and both branches (`_collect_ssh`, `_collect_winrm`) build that list. The dicts hold only strings / ints / `None` (`local_address`, `remote_address`, `remote_classification`, `pid`, `process_name`, `status`). No objects with thread affinity, nothing unpicklable — safe to marshal back from a worker thread.
  - Thread safety: `RemoteCollector.__init__` sets three booleans (`accept_unknown_hosts`, `accept_invalid_certs`, `allow_insecure_winrm_http`) and they are never mutated afterwards. All per-call state is local: `paramiko.SSHClient()` is constructed and closed inside `_collect_ssh`, `winrm.Session(...)` inside `_collect_winrm`. No module-level client, no class-level mutable state, no shared session. Each host constructs its own `RemoteCollector` inside the function (line 214), so moving the call into a thread cannot introduce a cross-host race.
  - Flow: the collector returns, then the fallback branches (`is_local` → `self.get_active_connections`) run, then the DB work — `await self.db.get_ports` (251) → `await self.db.add_derived_ports` (260) → `await self.db.add_active_connections` (264). No await sits between the collector return and those writes, but all three DB calls are plain awaits on the event loop, so they stay under the #11 lock.
  - Precedent: `asyncio` is already imported at `core/network_scanner.py:2`, and the file already offloads `socket.gethostbyaddr` with `await asyncio.to_thread(...)` at line 310. No new import, no new dependency.
  - All three expected conditions held, so the fix proceeded.
- Change (one call, same arguments, same positional form):
  ```python
  # before
  connections = collector.collect_connections(
      target,
      credentials["username"],
      credentials["password"],
      credentials["auth_type"]
  )
  # after
  connections = await asyncio.to_thread(
      collector.collect_connections,
      target,
      credentials["username"],
      credentials["password"],
      credentials["auth_type"]
  )
  ```
  Nothing else changed: same `try/except`, same logging, same fallbacks, same signature, same return value. DB writes stay on the event loop — **no** `await self.db.*` call is wrapped in `asyncio.to_thread`, so the #11 `asyncio.Lock` remains valid and the derived_ports / add_active_connections writes still run on the loop in their original order.
- Verification:
  - `python3 -m py_compile core/network_scanner.py` -> OK.
  - Static checks over the function body only (`collect_and_store_active_connections` → `scan_host`): `asyncio.to_thread` appears exactly once and its only target is `collector.collect_connections`; `re.search(r"to_thread\(\s*self\.db\.", body)` -> `False`; the three `self.db.*` call sites are `open_ports = await self.db.get_ports(scan_id)`, `await self.db.add_derived_ports(...)`, `await self.db.add_active_connections(...)` — all awaited, none threaded.
  - Event-loop-free timing (`/tmp/opencode/verify_thread.py`, not committed). `RemoteCollector.collect_connections` monkeypatched to `time.sleep(0.1); return []`; a ticker task records the gap between successive `await asyncio.sleep(0)` wakeups while the collector runs in a task. Pre-fix shape = direct call on the loop, post-fix shape = the real `collect_and_store_active_connections`:
    ```
    [PRE-FIX  direct call] collector blocks 100 ms | ticker samples=1 max gap=100.3 ms
    [POST-FIX to_thread    ] collector blocks 100 ms | ticker samples=89 max gap=11.0 ms
    VERDICT: event loop stalls 100.3 ms before, 11.0 ms after (9x less) -> loop stays free during the collector call
    [db write] active_connections rows=1 status=N/A connection_status/failed placeholder written on the loop: PASS
    ALL CHECKS PASSED
    ```
    The 11.0 ms residual is first-use thread-pool startup, not collector blocking. A second run (`/tmp/opencode/verify_thread2.py`, 5 back-to-back scans in one process) shows the steady state:
    ```
    run 1: max gap=   1.3 ms  p99=  1.28 ms  median= 1.10 ms  samples=91
    run 2: max gap=   1.2 ms  p99=  1.17 ms  median= 1.09 ms  samples=93
    run 3: max gap=   1.2 ms  p99=  1.18 ms  median= 1.10 ms  samples=92
    run 4: max gap=   1.2 ms  p99=  1.15 ms  median= 1.08 ms  samples=94
    run 5: max gap=   1.2 ms  p99=  1.17 ms  median= 1.08 ms  samples=93
    ```
    i.e. ~1.2 ms worst-case loop latency against a 100 ms blocking call — an ~80x reduction in stall.
  - Lock regression (#11 unaffected): re-ran `/tmp/opencode/verify_lock.py` unchanged — `[POST-FIX DatabaseManager, lock] 25 concurrent iterations, rows lost: 0`, `[POST-FIX wide txn] active_connections rows: 200 (expected 200)`, plus helpers / single-task / fk-failure / sequential-smoke all PASS, `ALL CHECKS PASSED`. Task B's committed row still survives Task A's rollback.
- Blocking calls found in the same function but deliberately NOT fixed (out of scope for #12):
  - `is_local(target)` — wraps `socket.gethostname()`, a synchronous NSS/DNS lookup. Three call sites (227, 234, 241).
  - `self.get_active_connections(scan_id)` — the local fallback: `psutil.net_connections(kind='inet')` plus one `psutil.Process(pid).name()` per connection. Synchronous, unbounded by connection count. Three call sites (229, 236, 242). This is the biggest remaining event-loop risk in the function and deserves its own issue.
  - `logger.*` calls — per-record file I/O depending on handlers; low impact, left alone.
- Behaviour change: hosts now run their SSH/WinRM collection on the default executor thread pool instead of the event loop, so the progress bar animates and other hosts' port scans continue during the up-to-30 s remote call. No change to what is collected or stored. Default executor size bounds how many collectors run truly in parallel; the batch `gather` still starts up to `max_concurrent` tasks, and surplus ones simply queue on the executor rather than blocking the loop.

### Missing indexes on hosts / ports / vulnerabilities / active_connections / derived_ports
- File: core/database.py
- Status: fixed
- Phase 1 findings:
  - Schema (`create` statements, exact lines): `scans` 73-81, `hosts` 84-93, `ports` 96-107, `vulnerabilities` 110-122, `active_connections` 135-149, `derived_ports` 153-163. Every table has `id INTEGER PRIMARY KEY AUTOINCREMENT`; no other index-bearing clause.
  - Existing indexes: **none**. `grep -rn 'CREATE.*INDEX' --include=*.py .` -> 0 hits repo-wide. The only implicit index SQLite creates here is the rowid/`sqlite_sequence` bookkeeping for AUTOINCREMENT, which is not usable for the lookup columns.
  - Idempotency: `initialize_tables` is fully re-runnable. All tables use `CREATE TABLE IF NOT EXISTS`; the two `ALTER TABLE vulnerabilities ADD COLUMN` calls (lines 126 and 130) are wrapped in `try/except` that swallows the "duplicate column" error, so a second run is a no-op. `CREATE INDEX IF NOT EXISTS` composes safely with that pattern and needs no extra guarding.
  - Query patterns (all filter on the proposed columns):
    - `get_hosts` — `core/database.py:567-570` and the duplicate at `core/report_generator.py:79-82`: `FROM hosts h WHERE h.scan_id = ?`, joined `LEFT JOIN ports p ON h.id = p.host_id`.
    - `get_ports` — `core/database.py:648-652` (+ `report_generator.py` copy): `FROM ports p JOIN hosts h ON p.host_id = h.id WHERE h.scan_id = ?`.
    - `get_vulnerabilities` — `core/database.py:606-610` (+ `report_generator.py` copy): `FROM vulnerabilities v JOIN hosts h ON v.host_id = h.id WHERE h.scan_id = ?`.
    - `active_connections` — `core/database.py:691-692` and `core/report_generator.py:146`: `WHERE scan_id = ? ORDER BY timestamp DESC`.
    - `derived_ports` — `core/database.py:547-550`: `WHERE scan_id = ? ORDER BY ip_address, port`.
    - **Composite** — `core/web_scanner.py:272-273`: `SELECT id FROM hosts WHERE scan_id = ? AND ip_address = ?`.
  - Composite decision: `hosts` gets a single composite `idx_hosts_scan_ip ON hosts(scan_id, ip_address)` instead of a single-column `idx_hosts_scan_id`. The leading `scan_id` column serves every scan_id-only query (`get_hosts`, and the `h.scan_id = ?` filter in the ports/vulns joins), and the second column serves the web_scanner lookup, which then runs as a covering index search. A separate single-column index would be redundant. Five indexes total.
  - ORDER BY check (stop condition 1): `derived_ports` and `active_connections` keep a residual `USE TEMP B-TREE FOR ORDER BY`. Rows per scan are bounded by open ports / observed sockets, so the sort is small and the indexes were not extended to cover it. Not expensive -> no stop.
  - Composite-premature check (stop condition 2): the composite is not premature. It replaces the single-column index at zero extra cost and is the only index serving `web_scanner`'s per-host lookup, which otherwise scans the whole `hosts` table once per host.
  - Ordering (stop condition 4): **triggered** — see the ordering note below.
- Exact DDL added (after all `CREATE TABLE` statements, i.e. after `derived_ports`, and before the single existing `commit()` now at line 185; same `await self.connection.execute(...)` pattern, committed by the existing commit):
  ```sql
  CREATE INDEX IF NOT EXISTS idx_hosts_scan_ip ON hosts(scan_id, ip_address);
  CREATE INDEX IF NOT EXISTS idx_ports_host_id ON ports(host_id);
  CREATE INDEX IF NOT EXISTS idx_vulnerabilities_host_id ON vulnerabilities(host_id);
  CREATE INDEX IF NOT EXISTS idx_active_connections_scan_id ON active_connections(scan_id);
  CREATE INDEX IF NOT EXISTS idx_derived_ports_scan_id ON derived_ports(scan_id);
  ```
  No table, column, type, or query was changed. No other file was touched.
- Verification:
  - `python3 -m py_compile core/database.py` -> OK.
  - `EXPLAIN QUERY PLAN`, before (indexes dropped) vs after (indexes present), each measured on a freshly opened connection — same-connection EXPLAIN is stale after `DROP INDEX` because of the Python sqlite3 schema cache:
    ```
    === without indexes ===                        === with indexes ===
    [get_hosts]                                    [get_hosts]
       SCAN h                                         SEARCH h USING INDEX idx_hosts_scan_ip (scan_id=?)
       BLOOM FILTER ON p (host_id=?)                  SEARCH p USING INDEX idx_ports_host_id (host_id=?) LEFT-JOIN
       SEARCH p USING AUTOMATIC COVERING INDEX
    [get_ports]                                    [get_ports]
       SCAN p                                         SEARCH h USING COVERING INDEX idx_hosts_scan_ip (scan_id=?)
       SEARCH h USING INTEGER PRIMARY KEY             SEARCH p USING INDEX idx_ports_host_id (host_id=?)
    [get_vulnerabilities]                          [get_vulnerabilities]
       SCAN v                                         SEARCH h USING COVERING INDEX idx_hosts_scan_ip (scan_id=?)
       SEARCH h USING INTEGER PRIMARY KEY             SEARCH v USING INDEX idx_vulnerabilities_host_id (host_id=?)
    [active_connections]                           [active_connections]
       SCAN active_connections                        SEARCH active_connections USING INDEX idx_active_connections_scan_id (scan_id=?)
    [derived_ports]                                [derived_ports]
       SCAN derived_ports                             SEARCH derived_ports USING INDEX idx_derived_ports_scan_id (scan_id=?)
       USE TEMP B-TREE FOR ORDER BY                   USE TEMP B-TREE FOR ORDER BY   (residual, accepted)
    [web_scanner host lookup]                      [web_scanner host lookup]
       SCAN hosts                                     SEARCH hosts USING COVERING INDEX idx_hosts_scan_ip (scan_id=? AND ip_address=?)
    ```
    All six queries moved from a table `SCAN` to `SEARCH ... USING INDEX` (three of them `COVERING`). No target table is scanned full any more.
  - Idempotency: `DatabaseManager(":memory:")`, `initialize_tables()` called three times -> no exception, and `SELECT name FROM sqlite_master WHERE type='index' AND name LIKE 'idx_%'` returns the identical list after runs 1 and 3:
    `['idx_active_connections_scan_id', 'idx_derived_ports_scan_id', 'idx_hosts_scan_ip', 'idx_ports_host_id', 'idx_vulnerabilities_host_id']`.
  - Raw rowid order unaffected: `SELECT id FROM hosts` with no `ORDER BY` still returns insertion order (`[1,2,3,4,5]`) — adding an index does not change the heap order itself.
  - #11 lock regression, unchanged: `[POST-FIX DatabaseManager, lock] 25 concurrent iterations, rows lost: 0`, `[POST-FIX wide txn] active_connections rows: 200 (expected 200)`, plus helpers / single-task / fk-failure / sequential-smoke `ALL CHECKS PASSED`. Indexes did not alter write behaviour or the lock's correctness.
  - #5 derived_ports smoke: 2 hosts / 3 ports seeded out of order; `get_derived_ports` still returns `[(10.0.0.1, 22), (10.0.0.2, 80), (10.0.0.2, 443)]` (ordered by ip_address, port) and `get_hosts` open-port counts are intact. PASS.
  - Large-DB cost (stop condition 5): 100k `hosts` rows inserted in 0.26 s; building `idx_hosts_scan_ip` on them took **51 ms**. Noticeable but small; see the note below.
- Ordering stop condition (triggered, resolved as Option A):
  - Three queries have no `ORDER BY` and their result order changes from insertion (rowid) order to index order once the index is used. Verified with deliberately inverted insertion order (id 1 = `10.0.0.250`, id 2 = `10.0.0.10`):
    ```
    CHANGED  get_hosts
             without: [[1, '10.0.0.250'], [2, '10.0.0.10']]
             with   : [[2, '10.0.0.10'], [1, '10.0.0.250']]
    CHANGED  get_ports
             without: [[1, 443], [2, 80], [3, 22]]
             with   : [[2, 80], [3, 22], [1, 443]]
    CHANGED  get_vulnerabilities
             without: [[1, 'B vuln'], [2, 'A vuln']]
             with   : [[2, 'A vuln'], [1, 'B vuln']]
    same     active_connections, derived_ports, web_scanner_host_lookup
    ```
  - Resolution (user decision, Option A): **accept index order.** No query edits, no `report_generator.py` change (both copies of the three queries shift identically, so the report and the `get_*` API stay mutually consistent). Nothing in the repo depends on the previous order: there is no `tests/` directory, no caller sorts or indexes by position, and the old order was implicit rowid order — never a contract. Practical effect: host / port / vulnerability lists now come back IP-sorted, which reads better in the report.
- Note: on a large existing DB, the first startup after this change will spend time building the indexes; this is a one-time cost (measured at 51 ms per 100k `hosts` rows). Existing rows are not modified, and subsequent startups pay nothing because `CREATE INDEX IF NOT EXISTS` is a no-op.

### Per-row commits make the network and web scanners fsync once per row
- Files: core/database.py, core/network_scanner.py, core/web_scanner.py
- Status: fixed (Option A′ — one transaction per host, plus one per URL for web findings)
- Root cause: every stored row paid its own durable commit. `scan_host` in `network_scanner.py` called `add_host` once and then `add_port` once per open port, and `add_port` ends in `await self.connection.commit()`. With the settings actually in force (`journal_mode=delete`, `synchronous=2` / FULL), each commit is an fsync. Cost therefore scales with rows written, not with hosts scanned, and the fsync is the dominant term.
  - Measured baseline (`/tmp/opencode/bench_commits.py`, 1000 `ports` rows, identical INSERT payload):
    ```
    ### tmpfs  /tmp
      per-row add_port (today)       1000 rows:     169.3 ms  (   169 us/row)  rows=1000
      single executemany+1 commit    1000 rows:       3.6 ms  (     4 us/row)  rows=1000
    ### btrfs  $HOME
      per-row add_port (today)       1000 rows:    6406.6 ms  (  6407 us/row)  rows=1000
      single executemany+1 commit    1000 rows:       9.2 ms  (     9 us/row)  rows=1000
    ```
    tmpfs hides the problem (no real fsync -> ~150-170 us/row); on the real filesystem it is ~6.3-6.4 ms per row, a ~40x penalty against the batched form and a ~38x penalty against tmpfs. The exact figure moves with fsync latency on the day (an earlier run of the same script gave 6272.3 ms / 6.27 ms per row), so read these as an order of magnitude, not a benchmark.
  - Whole-scan effect (`/tmp/opencode/bench_scan24.py`, 254 hosts x 8 open ports = 2286 commits):
    ```
    today: 1 commit per row       254 hosts x 8 ports =  2286 commits:    14817 ms
    batched: 1 commit per host    254 hosts x 8 ports =   254 commits:     1850 ms
    ```
    A /24 costs ~14.8 s of pure commit latency before any network work; the same rows batched cost ~1.85 s (earlier run: 14.9 s / 1.75 s).
  - Concurrency did not help: `scan_host` tasks still serialise on `DatabaseManager._write_lock` (#11), so the commits queue up but every one of them is still an fsync.
- Why Option A′ over the rejected shapes:
  - **B — transaction context manager + `contextvars`**: 3-file churn plus lock ownership becomes invisible at the call site (nothing in the call detects that the caller already holds the write lock, so a nested acquisition deadlocks), and a `contextvars`-based "am I already in a transaction" flag does not propagate correctly once #12's `asyncio.to_thread` moves work off the task. Rejected.
  - **C — `commit=False` keyword on the existing writers**: two silent footguns. Forgetting the flag anywhere reintroduces the #11-class cross-task rollback (a caller-side rollback then discards another host's rows), and a caller who forgets it *and* calls `db.commit()` deadlocks on the non-reentrant lock. A boolean that changes transaction semantics is not visible in the signature's type. Rejected.
  - **D — leave it to SQLite (WAL / `synchronous=NORMAL`)**: does not remove the per-row work, only reduces fsync cost, and changes durability globally for a local-variable problem. WAL stays a separate lever (see below).
- Change:
  - `core/database.py` — two new methods only. `add_host`, `add_port`, `add_vulnerability`, and every other existing method are untouched; no signature changed.
    - `add_host_with_ports(scan_id, ip_address, is_alive, hostname, ports) -> int` (line 401): acquires `async with self._write_lock:` for the whole body, `INSERT INTO hosts`, `host_id = cursor.lastrowid`, one `executemany` over `ports` when the list is non-empty, one `await self.connection.commit()`, returns `host_id`. On exception: `rollback()` then `raise`.
    - `add_vulnerabilities_batch(host_id, vulnerabilities) -> int` (line 499): acquires the same lock, returns `0` for an empty list **before executing any statement** (so no commit at all), otherwise one `executemany` over `vulnerabilities`, one `commit()`, returns `len(vulnerabilities)`. On exception: `rollback()` then `raise`.
    - Both follow the existing writer shape exactly (same lock, same commit-inside-`try` / rollback-in-`except` / `raise`).
  - `core/network_scanner.py` (`scan_host`, call at line 337): the `await self.db.add_host(...)` plus the `for port ... await self.db.add_port(...)` loop are replaced by one `ports_list` comprehension (same five fields, same `json.dumps(service_info) if service_info else None` expression) and a single `await self.db.add_host_with_ports(scan_id, ip, is_alive, hostname, ports_list)`. The surrounding `try`/`except Exception` and the `logger.error(f"Failed to store host {ip} in database: {e}")` are unchanged, so a failing batch still logs and drops that host only. `scan_targets` and `collect_and_store_active_connections` untouched.
  - `core/web_scanner.py` (`scan_host`, call at line 323): the `async with self.db.write_lock:` block, the raw `INSERT INTO vulnerabilities` loop and its manual `commit()`/`rollback()` are replaced by a `vuln_rows` list built with the title decoration **inlined unchanged** (`finding.get("header", finding.get("type", ...))`, the `on Port {port}/{protocol.upper()}` suffix, and the `f"Port {port}" not in title` guard) and one `await self.db.add_vulnerabilities_batch(host_id, vuln_rows)` per URL. Granularity is preserved: the call is inside the existing per-URL loop, so one URL's findings are still one transaction (one URL failing does not roll back another URL's findings). URL fetching, header checks and SSL checks untouched. The existing per-host `try`/`except` still catches a batch failure.
- Grep (no raw connection writes left in the scanners):
  ```
  $ grep -n "connection.execute\|connection.commit\|connection.rollback\|write_lock" core/network_scanner.py core/web_scanner.py
  core/web_scanner.py:270:        cursor = await self.db.connection.execute(
  ```
  One hit remains and it is the pre-existing **read-only** `SELECT id FROM hosts WHERE scan_id = ? AND ip_address = ?` used to resolve `host_id`. Zero occurrences of `write_lock`, `connection.commit` and `connection.rollback` in either scanner. All writes now go through a `DatabaseManager` method that owns the lock.
- Verification (`python3 -m py_compile core/database.py core/network_scanner.py core/web_scanner.py` -> OK; throwaway scripts under `/tmp/opencode/`, not committed):
  - Batch behaviour and commit counts, commit/rollback counted by wrapping `db.connection.commit` / `.rollback` (`/tmp/opencode/verify_batch.py`):
    ```
    [1 host + 1000 ports] host_id=1 port rows=1000 commits=1 rollbacks=0 2.30 ms
    [1 host + 0 ports  ] host_id=1 port rows=0 commits=1 (empty list skips executemany)
    [100 vulnerabilities ] returned=100 rows=100 commits=1 0.25 ms
    [empty vuln batch   ] returned=0 commits=0 (no statement executed)
    [fk failure         ] IntegrityError -> rollbacks=1
    [reuse after rollback] inserted=1 (connection still usable)
    [scan_host wiring   ] hosts=1 ports=[22, 80, 443, 8080] commits=1 158.25 ms
    [scan_host error    ] hosts stored=0 (exception logged, host dropped as before)
    [btrfs 1000 ports   ] 8.79 ms, 1 commit (was 6272 ms with per-row commits)
    ```
    - 1000 ports in one host: exactly 1 commit, 1 transaction. 8.79 ms on btrfs vs 6272 ms per-row — the fsync is gone from the inner loop.
    - Zero-port host still commits once (the host row must be durable).
    - 100 vulnerabilities: 1 commit. Empty list: 0 commits, so a URL with no findings writes nothing.
    - Failure path: an FK violation rolls back once, commits nothing, and the connection is immediately reusable for the next batch.
    - Scanner wiring: `scan_host` with 4 open ports from 5 scanned ports produced 1 host, ports `[22, 80, 443, 8080]` with service names intact, `open_ports_count == 4`, and **1 commit total** (previously 5).
    - Error path unchanged: a `service_info` of `None` still raises inside the batch, is logged, and drops that host only.
  - Web scanner granularity (`/tmp/opencode/verify_web_batch.py`, fake `check_headers`/`check_ssl`, no network):
    ```
    [web_scanner] vulns=5 commits=2 (1 per URL, preserved granularity)
       X-Frame-Options on Port 443/HTTPS
       X-Frame-Options on Port 80/HTTP
       missing_hsts on Port 443/HTTPS
       missing_hsts on Port 80/HTTP
       ssl_error on Port 443/HTTPS
    [web_scanner] protocols=['http', 'http', 'https', 'https', 'https']
    [web_scanner] no-findings URL -> commits=0 (nothing written)
    ```
    Two URLs produced 5 rows in 2 commits — the per-URL granularity the old block had is intact. Title decoration still appends `on Port <n>/<PROTO>` for both header and SSL findings, and never double-appends. A URL with no findings writes nothing.
  - #11 lock regression (`/tmp/opencode/verify_lock.py`), unchanged: `25 concurrent iterations, rows lost: 0`; `200/200` rows in the wide-transaction test; helpers / single-task / fk-failure / sequential smoke `ALL CHECKS PASSED`. The new methods take the same lock, so batching did not weaken the cross-task isolation #11 established.
  - #5 derived_ports smoke: still a separate table with its own rows (`derived=1` in the smoke output); `get_derived_ports` ordering and `get_hosts` port counts unchanged. PASS.
  - #6 risk-score assembly (`/tmp/opencode/verify_score6.py`): scenario A -> `total=0 score=0 grade=A`; scenario C (Apache 2.4.49 -> `CVE-2021-41773`, plus one web HIGH and one web LOW) -> `total=3 score=36 grade=B level=Low`, counts `{CRITICAL:1, HIGH:1, LOW:1}`, `cve_findings` contains the CVE. Template data keys unchanged (22 keys, `vuln_counts` is not and never was a key; the template reads `vulnerability_breakdown`). PASS.
  - #10 template render/XSS regression (`/tmp/opencode/verify_render.py`): `ALL CHECKS PASSED`.
- ACID note: each host is one transaction (host row + all its ports), and each URL's findings are one transaction. A crash or an error mid-batch rolls back that host (or that URL) only — no partial host with orphan ports, and no cross-host loss, because every batch holds `_write_lock` for its whole body and commits before releasing it. Nothing outside the batch can be caught by the rollback. Rows already written by earlier hosts stay committed.
- Residual cost and the next lever: batching removes the per-row fsync but not the per-host one. A single commit still costs ~6.9 ms on btrfs (8.79 ms for 1000 ports minus ~2 ms of insert work), so a /24 is ~1.85 s of commit time (measured above; 254 commits, so ~7.3 ms each). Further gains need WAL (`journal_mode=WAL` with `synchronous=NORMAL`) or a scan-level transaction, both of which change durability or transaction lifetime and belong in their own issue. Not done here.
- Carried-forward: `DatabaseManager.add_vulnerability` still has zero callers (kept, not removed — out of scope); `self.semaphore` at `core/network_scanner.py:41` is still dead code; the `N/A` placeholder in `add_host_with_ports`'s field handling and the duplicate-derived-row risk are untouched.

### is_local() blocks the event loop on socket.gethostname()
- Files: core/network_scanner.py
- Status: fixed
- Root cause: `is_local()` was a plain sync function whose every call did `socket.gethostname()` inline. It was called from `collect_and_store_active_connections` (three sites) and from `_iter_work_items`, so each call stalled the whole event loop for the duration of the syscall. The network scanner runs hosts concurrently on one loop, so the stall froze port scans, the rich progress bar, and every other in-flight coroutine. `gethostname()` is usually fast (cached `/etc/hostname` read), but it is a syscall on a path taken per host, and the fix is free.
- Change:
  - `is_local(target)` is now `async def`. Loopback names (`127.0.0.1`, `localhost`, `::1`) short-circuit without any syscall; otherwise it returns `is_local_target(target, await asyncio.to_thread(socket.gethostname))`.
  - New module-level pure helper `is_local_target(target, hostname)` plus a `_LOCAL_NAMES` frozenset hold the actual comparison, so the same rule is not duplicated.
  - All three async call sites in `collect_and_store_active_connections` now `await is_local(target)`.
  - `_iter_work_items` is a **sync generator** (`itertools.islice` drives it), so it cannot `await`. It now takes `local_hostname: str = ""` and calls `is_local_target(ip, local_hostname)`; `scan_targets` resolves the hostname exactly once per scan with `await asyncio.to_thread(socket.gethostname)` and passes it in. Previously the syscall ran once per host inside the generator — so this is also fewer syscalls (1 per scan instead of 1 per host).
  - Selection semantics unchanged: an item is added for `credentials` or a local target, exactly as before.
- Verification (`/tmp/opencode/verify_fix1.py` and `/tmp/opencode/verify_fix1_driver.py`, not committed). `socket.gethostname` was patched to `time.sleep(0.1)`; a concurrent `asyncio.sleep(0)` spinner recorded every loop gap:
  ```
  [stall] old sync is_local():  100.2 ms   new awaited is_local():    1.2 ms
  [fastpath] loopback names short-circuit without a syscall: PASS
  [semantics] 'myhost' -> True, '10.0.0.9' -> False: PASS
  [workitems] local, no creds: 2  remote, no creds: 1  remote, creds: 2
  [fallback] stored rows=1 status=ESTABLISHED
  FIX 1 CHECKS PASSED
  ```
  - The old shape stalls the loop for the full 100 ms; the awaited shape peaks at 1.2 ms, which is the spinner's own granularity, not the syscall.
  - Fast path proven to make zero `gethostname` calls (a counting stub stayed at 0 for `127.0.0.1`, `localhost`, `::1`).
  - Work-item selection matches the old rule in all three combinations (local/no creds = 2 items, remote/no creds = 1, remote/creds = 2).
  - `collect_and_store_active_connections` still stores through the local fallback (1 row, status `ESTABLISHED`).
  - Driver smoke: `scan_targets(["127.0.0.1"])` scheduled both `scan_host` and `collect_and_store_active_connections`; a remote target scheduled `scan_host` only.
- Note: `core/network_scanner.py` imports nothing new; `socket` and `asyncio` were already imported.

### get_active_connections() blocks the event loop for the whole psutil sweep
- Files: core/network_scanner.py
- Status: fixed
- Root cause: `get_active_connections` called `psutil.net_connections(kind='inet')` and then, for every connection with a pid, `psutil.Process(pid).name()`. Both are blocking syscalls (`/proc/net/*` reads, per-pid `/proc/<pid>/` reads). It was called directly from `collect_and_store_active_connections`, so one sweep blocked the loop for tens of milliseconds on a busy host — the same loop that is driving hundreds of concurrent port scans. This was the largest remaining event-loop blocker after #12.
- Change:
  - `get_active_connections` is now `async def` and returns `await asyncio.to_thread(self._get_active_connections_sync, scan_id)`. The old body was moved verbatim into the new private `_get_active_connections_sync`; field extraction, `classify_ip`, `map_tcp_state`, the `Unknown`/`Access Denied` handling and the `except Exception -> logger.error` all unchanged.
  - The three call sites now `await self.get_active_connections(scan_id)`.
  - The DB write was **not** moved: `await self.db.add_active_connections(...)` still runs in `collect_and_store_active_connections` on the event loop, after the thread returns. `to_thread` wraps only the psutil sweep.
  - No external caller existed (repo-wide grep found only these three), so the sync→async change breaks nothing.
- Verification (`/tmp/opencode/verify_fix2.py`, not committed). `psutil.net_connections` and `psutil.Process.name` were each patched to `time.sleep(0.1)`; a `asyncio.sleep(0)` spinner measured loop gaps and thread ids were recorded on both sides:
  ```
  [stall] sync collection:  200.5 ms   awaited collection:    1.6 ms
  [collect] rows=2 -> [('10.0.0.5:5000', '10.0.0.9:443', 'proc4242', 'ESTABLISHED'), ('127.0.0.1:8080', 'N/A', 'Unknown', 'LISTEN')]
  [threads] collect_ident==main: False   db_write_ident==main: True
  [store  ] rows in DB=2 status=ESTABLISHED
  FIX 2 CHECKS PASSED
  ```
  - 200 ms of blocking (two 0.1 s calls) becomes 1.6 ms of loop gap; the collection is observed on a worker thread and the DB write on the event loop thread, which is exactly the required split.
  - Result shape unchanged: remote connection classified non-`N/A`, pid-less row stays `Unknown` with `remote_address == "N/A"`.
  - The stored rows survive the round trip through `add_active_connections`.

### datetime.utcnow() is deprecated
- Files: core/database.py, core/web_scanner.py (`core/report_generator.py` needed no change — it had no `utcnow()`)
- Status: fixed
- Root cause: `datetime.utcnow()` returns a naive datetime whose value is UTC but whose `tzinfo` is `None`. It is deprecated in Python 3.12+ and removed in a future release. A naive UTC value also silently breaks any comparison against an aware datetime, which is exactly what bit the SSL expiry check below.
- Change:
  - `core/database.py` — three sites (`create_scan` start_time, `update_scan_status` end_time, `add_active_connections` timestamp) now use `datetime.now(timezone.utc).isoformat()`. `timezone` was already imported. `add_derived_ports` already used the aware form.
  - `core/web_scanner.py` — one site (`check_ssl` expiry check). The certificate's `notAfter` is GMT but `strptime(..., '%Z')` returns a naive datetime, so the parsed value gets `tzinfo=timezone.utc` when missing, and `now` is `datetime.now(timezone.utc)`. Without that attach the comparison would raise `TypeError` (and `check_ssl` only catches `ValueError` there), which is why the two changes belong together. `from datetime import datetime, timezone`.
  - `.isoformat()` kept everywhere; no `strftime` substitution, no precision change.
- Stored-format note: aware ISO strings carry a `+00:00` suffix (`2026-11-08T11:35:36.163166+00:00`), where the deprecated call produced a naive string. This is the one observable difference. It is safe: `report_generator` already parses with `fromisoformat(... .replace("Z", "+00:00"))` and normalises a missing `tzinfo` (the #7 fix), so durations and `scan_date` keep working. Lexicographic `ORDER BY start_time` still orders correctly for same-format rows; across the migration boundary two rows with the identical second compare `...:00` < `...:00+00:00`, i.e. new rows sort above old ones at the same instant — harmless, and only for pre-existing rows.
- Verification (`/tmp/opencode/verify_fix3.py`, not committed):
  ```
  [store] start_time=2026-11-08T11:35:36.163166+00:00
  [store] end_time=2026-11-08T11:35:36.213828+00:00
  [report] scan_duration='00:00' (must not be 'N/A')
  [ssl] past cert findings=['ssl_error:SSL certificate has expired and is no longer val']
  [ssl] future cert findings=[]
  FIX 3 CHECKS PASSED
  ```
  - Stored timestamps are aware, parse back to `utcoffset == 0`, and are within 5 s of wall clock.
  - `end_time > start_time` as a string, and `_prepare_template_data` computes a real duration instead of `N/A`.
  - Expiry path: a 2020 `notAfter` produces the `expired_certificate` finding with the days count; a 2099 `notAfter` produces no finding and raises nothing (the aware/naive `TypeError` regression is specifically covered).
  - `grep -rn "utcnow" --include=*.py .` -> none.

### SSL check reports verified=True for connections that never completed
- Files: core/web_scanner.py
- Status: fixed
- Root cause: `check_ssl`'s verified probe set `verified = True` in its generic `except Exception` branch. That branch catches everything that is not a certificate error — connection refused, timeout, reset, protocol error — so a port with no TLS listener at all was recorded as a *verified* handshake. The flag then suppressed the `TLS certificate validation failed` warning at the end of the method. The only correct statement about a refused connection is that nothing was verified.
- Change: the generic `except Exception` branch now sets `verified = False` (comment updated to say the handshake never completed). `verified = True` remains only on the success path, after `writer.wait_closed()`. The `SSLCertVerificationError` branch was already `False` and is untouched. The unverified second probe, the expiration/self-signed checks and the returned findings are unchanged — failing to verify still does not stop certificate details from being reported.
- Verification (`/tmp/opencode/verify_fix4.py`, not committed; `asyncio.open_connection` faked for each case, `logger.warning` captured):
  ```
  [connection refused] findings=0 verified=False warnings=1 -> TLS certificate validation failed for 10.0.0.5:443
  [timeout          ] findings=0 verified=False warnings=1 -> TLS certificate validation failed for 10.0.0.5:443
  [cert verify error] findings=1 verified=False warnings=1 -> TLS certificate validation failed for 10.0.0.5:443
  [handshake ok     ] findings=0 verified=True warnings=0
  FIX 4 CHECKS PASSED
  ```
  - `ConnectionRefusedError` and `asyncio.TimeoutError` now leave `verified` False (observable through the warning), where the old code left it True.
  - A real certificate-verification failure still produces its finding, and the flag stays False.
  - A completed handshake stays `verified = True` with no warning, so the success path did not regress.
- Note: the warning text is now emitted for "port is not TLS" as well as "certificate is bad", because that is what the flag means. If that proves noisy on scans with many non-TLS ports, the wording should change; the flag semantics should not.
- Regression sweep after all four fixes (all pass): `verify_batch` (`ALL CHECKS PASSED`), `verify_web_batch` (`WEB CHECKS PASSED`), `verify_lock` (`ALL CHECKS PASSED`, 25 concurrent iterations rows lost 0), `verify_score6` (`SCORE CHECKS PASSED`, `total=3 score=36 grade=B`), `verify_render` (`ALL CHECKS PASSED`), `verify_thread2` (max loop gap 1.1-1.5 ms across 5 runs), `verify_fix1_driver` (`DRIVER SMOKE PASSED`). `python3 -m py_compile` clean on all four files.

### `--password` accepts the remote secret on the command line
- Files: main.py
- Status: fixed
- Root cause: `--password` / `-P` took the remote password as an argument, so the secret landed in `ps` output, shell history, and any process-audit log. Its own help text admitted the exposure and asked the user to prefer `SECAPPLIANCE_PASSWORD` — a flag that exists only to be avoided should not be offered. The surrounding resolution logic (`password or os.environ.get(...)`) also made the environment variable a silent second choice behind the leakier input.
- Change:
  - The `password` option is deleted from `scan()`; `--password`/`-P` no longer parse (exit 2, "unexpected extra argument"). `Optional` and `getpass` are still used elsewhere, but the `getpass` import became unused and was removed.
  - Resolution order is now env-first, prompt-second: `os.environ.get("SECAPPLIANCE_PASSWORD")`, else `typer.prompt(f"Password for {username}@{target}", hide_input=True)` (echo disabled).
  - The abort path catches `(EOFError, KeyboardInterrupt, click.Abort, typer.Abort)`. That tuple is empirical: on the installed typer 0.28, `typer.prompt` raises `typer.exceptions.Abort` (a `RuntimeError` subclass, *not* `click.Abort`), so catching only `click.Abort` let the abort escape and the friendly message never printed. `click.Abort` is kept for older typer releases, which is what `import click` is for.
  - The stale "…or provide a password" wording is replaced with "Set SECAPPLIANCE_PASSWORD or enter one at the prompt."; the `scan()` docstring now states the password is never accepted as an argument.
- Verification (`/tmp/opencode/verify_fix5.py`, not committed; `main.asyncio.run` replaced with a stub that reads the closure and closes the coroutine, so **no scan runs**):
  ```
  [env    ] exit=0 prompted=False creds={'username': 'alice', 'password': 'from-env', 'auth_type': 'winrm'}
  [prompt ] exit=0 prompted=True creds={'username': 'alice', 'password': 's3cret', 'auth_type': 'winrm'}
  [eof    ] exit=1 msg=True
  [anon   ] exit=0 creds=None prompted=False
  [flag   ] exit=2 (must be 2 = unknown option)
  FIX 5 CHECKS PASSED
  ```
  - `main.py scan --help` no longer contains `--password`.
  - Env var present: no prompt, value reaches the credential dict. Env var absent: prompt is shown with echo off and the typed value is used.
  - Empty stdin (EOF) exits 1 with the actionable message. No username: credentials stay `None`, no prompt.
  - `--password leak` is rejected as an unknown option (exit 2).
- Follow-up (resolved, see "Follow-up: README still documented --password and the logger wrote a file at import"): `README.md` still documented the `--password` row in its option table and the surrounding "prefer the env var" note. Both are now removed/reworded.

### Database and log paths are relative to the current working directory
- Files: main.py
- Status: fixed
- Root cause: `get_db_path()` was `Path("data") / "secappliance.db"` under the CWD, so the scan database moved with the shell's working directory: run from `/tmp`, get a fresh empty DB and lose every previous scan. `utils.logger` had the same shape — `setup_logger()` defaults to `log_file='secappliance.log'` and is instantiated at import, so the log file also landed in whatever directory happened to be current.
- Change:
  - New `get_app_data_dir()`: `platformdirs.user_data_dir("SecAppliance")` when importable, else `Path.home() / ".secappliance"`, then `mkdir(parents=True, exist_ok=True)`. `platformdirs` is imported inside the function because it is optional — no new hard dependency.
  - `get_db_path()` -> `<data dir>/secappliance.db`; new `get_log_path()` -> `<data dir>/secappliance.log`.
  - New `redirect_file_logging(log_path)`: because `utils.logger` attaches its CWD-relative `FileHandler` at import time, the handler is re-pointed at the data dir at the start of `scan()` — the old handler is removed and closed, formatter and level are carried over, the console handler is untouched. Done before the `--verbose` level loop so the moved handler picks up the level too.
  - Report output is unchanged and deliberately still CWD-relative (`--output-dir` default `Path("reports")`): users expect the report where they run the command. Only durable state (DB, logs) moved.
- Verification (`/tmp/opencode/verify_fix6.py`, not committed; run with `os.chdir(tmpdir)` so any CWD write is visible):
  ```
  [platformdirs] /tmp/.../xdg/SecAppliance  exists=True
  [fallback    ] /tmp/.../home/.secappliance  exists=True
  [paths       ] db=secappliance.db log=secappliance.log parent=SecAppliance
  [redirect    ] exit=0 handlers=['StreamHandler:-', 'FileHandler:/tmp/.../xdg/SecAppliance/secappliance.log']
  [logfile     ] /tmp/.../xdg/SecAppliance/secappliance.log bytes=64 probe=True
  [cwd         ] cwd/data created=False  cwd/reports=True (reports is CWD-relative by design)
  FIX 6 CHECKS PASSED
  ```
  - With `platformdirs` available the returned path is exactly what it reports; with the import blocked the `~/.secappliance` fallback is used and created. Both branches create the directory (`parents=True`).
  - A real unpatched call on this machine returns `/home/anonymous/.local/share/SecAppliance`, created.
  - After `scan()` starts, the logger has one `StreamHandler` (console) and one `FileHandler` whose `baseFilename` is `<data dir>/secappliance.log`; a probe record written post-redirect is present in that file.
  - No `data/` directory is created in the CWD any more; `reports/` still is.
- Dependency note: `platformdirs` 4.14.3 is installed in the environment but **is not in `requirements.txt`**. `requirements.txt` was not edited (per the stop condition). The import is guarded, so a missing `platformdirs` degrades to `~/.secappliance` instead of failing — but the next packaging pass should pin it if the platform-native location is wanted on fresh installs.
- `:memory:` note: nothing in the path change touches in-memory databases — tests construct `DatabaseManager(":memory:")` directly and never call `get_db_path()`. No `tests/` directory exists to break.
- Follow-up (resolved, see "Follow-up: README still documented --password and the logger wrote a file at import"): an empty `secappliance.log` was still created in the CWD at import time by `utils/logger`, before this redirect could move it. That import-time handler is gone; the file handler is now created only when `main.py` asks for one.

### auth_type defaults disagree (winrm in the CLI, ssh in the collector)
- Files: main.py, core/remote_collector.py
- Status: fixed
- Root cause: `scan()` defaulted `--auth-type` to `"winrm"` while `RemoteCollector.collect_connections()` defaulted `auth_type='ssh'`. The CLI always passes its value, so the collector default was dead on that path — but any other caller (or a future one) silently got SSH from the library and WinRM from the CLI for the same nominal action. The CLI option also accepted any string, deferring the rejection to a logged `Unsupported auth type` at collection time instead of failing at parse time.
- Change:
  - `core/remote_collector.py`: `collect_connections(..., auth_type: str = 'winrm')` — matches the CLI.
  - `main.py`: the option is typed `AuthType` (new `class AuthType(str, Enum)` with `winrm`/`ssh`), default `AuthType.winrm`. Invalid values are rejected at parse time (exit 2). The value is normalised with `.value` when building the credential dict, so everything downstream (`NetworkScanner` -> `RemoteCollector`) still receives a plain `str`.
  - `click.Choice` was **not** used, contrary to the brief: on the installed typer 0.28 `click_type=click.Choice([...])` renders the metavar as `<function>` (help shows `<function>` instead of the choices) and a rejected value surfaces as an unhandled `BadParameter` traceback with exit 1. A three-way probe (`/tmp/opencode/probe_choice.py`) showed `click_type` broken both with and without `case_sensitive`, while the enum annotation produced `<winrm|ssh>` and exit 2. The enum gives the same restriction with correct help and the correct exit code, so it is used instead.
- Verification:
  ```
  --auth-type  -a  <winrm|ssh>  Authentication protocol to use for deep collection.  [default: winrm]

  Invalid value for '--auth-type' / '-a': 'ftp' is not one of 'winrm', 'ssh'.   (exit 2)

  ['--username','u']                 -> 0 {'username': 'u', 'password': 'p', 'auth_type': 'winrm'}
  ['--username','u','--auth-type','ssh'] -> 0 {'username': 'u', 'password': 'p', 'auth_type': 'ssh'}
  auth_type stays a plain str downstream: PASS
  ```
  - `main.py scan --help` shows `[winrm|ssh]` (typer renders it as `<winrm|ssh>` plus `[default: winrm]`); `--auth-type ftp` exits 2 with a readable message.
  - `inspect.signature(RemoteCollector.collect_connections)` default is now `winrm`, and routing with no `auth_type` hits `_collect_winrm` (with `ssh` passed explicitly it hits `_collect_ssh`).
- Combined regression: `python3 -m py_compile main.py core/remote_collector.py` clean; fix 5 and fix 6 suites re-run green after the fix 7 edit; `--target 10.0.0.5` with `--output-dir <tmp>` never ran a real scan (the `asyncio.run` stub closes the coroutine before execution).


### Follow-up: README still documented --password and the logger wrote a file at import
- Files: utils/logger.py, main.py, README.md
- Status: fixed (follow-ups to the `--password` removal and the app-data-dir change)
- Root cause, two halves:
  1. `utils/logger.py` created a `logging.FileHandler('secappliance.log')` at **import time** (`logger = setup_logger()` at module bottom). Every process that imported the logger — including every CLI run — wrote into the CWD before `main.py` could re-point it, and startup crashed outright if the CWD was read-only or unwritable, which made the "logs live in the app data dir" fix incomplete.
  2. `README.md` still listed `--password` / `-P` in its option table and told readers the flag existed, contradicting the CLI after the flag was removed.
- Change:
  - `utils/logger.py`: `setup_logger(name, level)` now returns a console-only logger (`StreamHandler` with the colored formatter). The `log_file` parameter is gone; importing the module touches no file system. New `attach_file_handler(logger, log_path, level=None) -> bool` adds the plain file handler, replacing any existing one (safe to call repeatedly), and returns `False` after a `logger.warning(...)` if the path cannot be opened — so a bad or unwritable directory degrades to console logging instead of raising. Module-level `LOG_FORMAT` / `LOG_DATE_FORMAT` constants replace the two duplicated format literals.
  - `main.py`: `redirect_file_logging()` is deleted (the logger owns handler creation now); `scan()` calls `attach_file_handler(logger, get_log_path())` before the `--verbose` level loop, unchanged in effect.
  - `README.md`: the `--password` row is removed from the flag table; the password note now says credentials are never accepted on the command line, names `SECAPPLIANCE_PASSWORD` plus the no-echo prompt, and documents the per-user data directory while noting reports stay CWD-relative.
- Verification:
  ```
  [ro-cwd import] exit=0 handlers=['StreamHandler'] cwd files: []
  [unwritable  ] attached=False handlers=['StreamHandler'] (console-only fallback, ENOTDIR)
  [eacces      ] attached=False handlers=['StreamHandler'] (Errno 13, as uid 1000)
  [writable    ] first=True second=True file_handlers=['b.log'] (replaced, not stacked)
  [degrade     ] handlers=['StreamHandler'] (stale file handler removed)
  ```
  - Importing `utils.logger` in a 0555 CWD succeeds, logs to the console, and creates **no** file there.
  - `attach_file_handler` on a path whose parent is a file (`[Errno 17]`) and on a read-only directory (`[Errno 13] Permission denied`) both warn and leave only the `StreamHandler`.
  - Two calls replace the handler instead of stacking it; a failed attach after a successful one leaves no stale handler.
  - `grep -c -- "--password" README.md` -> `0`; `main.py scan --help` still shows `[winrm|ssh]` and no password option.
  - Re-ran `verify_fix5` (`FIX 5 CHECKS PASSED`) and `verify_fix6` (`FIX 6 CHECKS PASSED`) after the logger rework — the file handler still lands on `<data dir>/secappliance.log` at scan start, no `data/` dir in the CWD, `reports/` still CWD-relative.
  - `python3 -m py_compile utils/logger.py main.py` clean. Help text greps ok.

### Final low-priority batch: unpinned requirements, N/A CSS class, implicit row order, dead code
- Files: requirements.txt, reporting/templates/executive_report.html, core/database.py, core/report_generator.py, core/network_scanner.py
- Status: fixed (3 of 4 findings; the `self.semaphore` half was not reproducible and is intentionally unchanged)

**8. `requirements.txt` was unpinned**
- Root cause: all nine entries were bare names, so two installs a month apart could resolve to different major versions of `typer`, `aiohttp`, `paramiko`, `rich`, etc. Nothing recorded what the code was actually written against.
- Change: every entry is now an exact `==` pin, plus two additions — `click` (imported directly by `main.py` for `click.Abort`, previously satisfied only transitively via `typer`) and `platformdirs` (imported by `get_app_data_dir()`; the missing pin was flagged in the fix 6 entry). Versions came from a clean throwaway resolve of the old file (`uv venv` + `uv pip install -r requirements.txt` + `pip freeze` in `/tmp/opencode/reqvenv`, CPython 3.13.18), not from guesswork:
  ```
  aiohttp==3.14.5    jinja2==3.1.6      typer==0.28.0     colorama==0.4.6
  aiosqlite==0.22.1  psutil==7.2.2      paramiko==5.1.0   pywinrm==0.5.0
  rich==15.0.0       click==8.5.1       platformdirs==4.14.5
  ```
- `requirements.txt` is now fully pinned. No new dependency was introduced: `click` and `platformdirs` were already import requirements of the code (and already installed by any working install), they were just absent from the file.

**9. `N/A` connections rendered with a class no stylesheet defines**
- Root cause: `remote_classification` is a display string (`LAN` / `WAN` / `N/A`). `|lower` produced `classification-n/a`; CSS cannot carry a `/` in a bare class selector, and `style.css` defines `.classification-n-a` (line 632), so placeholder rows silently lost their badge styling.
- Change: `reporting/templates/executive_report.html:273` -> `class="classification-{{ conn.remote_classification|lower|replace('/', '-') }}"`.

**10. Both list queries returned rows in whatever order SQLite happened to produce**
- Root cause: `get_vulnerabilities` and `get_ports` had no `ORDER BY`, so report sections reordered between runs on identical data (vacuum, re-index, or a different plan could change it), and no stable tie-break existed for equal severities. `ReportGenerator._get_vulnerabilities_data` carries its own copy of the vulnerability SQL and had the same gap, so a fix applied to only one side would have left the rendered report and the raw API disagreeing.
- Change:
  - `core/database.py` `get_ports`: `ORDER BY p.port_number`.
  - `core/database.py` `get_vulnerabilities` and `core/report_generator.py` `_get_vulnerabilities_data` (identical clause in both, to prevent divergence):
    ```sql
    ORDER BY CASE UPPER(v.severity)
                 WHEN 'CRITICAL' THEN 0 WHEN 'HIGH' THEN 1
                 WHEN 'MEDIUM'   THEN 2 WHEN 'LOW'  THEN 3
                 ELSE 4
             END,
             h.ip_address,
             v.port
    ```
  - **Deviation from the brief, deliberate:** the brief asked for `ORDER BY severity DESC`. That produces the wrong order for this schema, twice over. Stored severity is mixed case — `config/signatures.json` holds `High`/`Medium`/`Low` (14 rows) while `core/vuln_lookup.py` holds `CRITICAL`/`HIGH`/`MEDIUM` (and `web_scanner.py:321` defaults to `Info`), and SQLite's default collation is byte-wise, so a bare `DESC` sorts `Medium` above `MEDIUM` above `LOW`. Even case-folded, alphabetical `DESC` is `MEDIUM, LOW, HIGH, CRITICAL` — critical findings last, on a security report. The `CASE` expression maps the four known severities to explicit ranks (`UPPER()` folds the mixed case) and sends anything unrecognised to rank 4, i.e. last. The required tie-break (`ip_address, port`) is preserved verbatim.
  - `_get_hosts_data` / `get_hosts` were left alone: neither has an `ORDER BY` and no clause was added for them here, so there is nothing to keep in sync. Worth a follow-up — the grouped host table is the one remaining unordered list.

**11. Dead code**
- `core/database.py` `add_vulnerability`: confirmed zero callers (`grep -rn "add_vulnerability(" --include="*.py" .` -> 0). Removed the whole 39-line method; every write path already goes through `add_vulnerabilities_batch`, which uses the same `_write_lock`, `INSERT` column list and rollback handling. No import breakage — `py_compile` clean and `DatabaseManager` imports fine.
- `core/network_scanner.py` `self.semaphore`: **not reproducible, not removed.** It is not dead: it is the concurrency cap on the hot path at `core/network_scanner.py:106` (`async with self.semaphore:` wrapping `scan_port`), constructed at line 55 from the `max_concurrent` constructor argument (default 200). The outer runner batches hosts by `batch_size = max_concurrent` (line 448) and `scan_host` gathers one task per port, so the unguarded ceiling is `batch_size x len(common_ports)` ≈ 200 x ~100 concurrent sockets — fd exhaustion territory. Deleting the attribute would fail at the first `scan_port` call with `AttributeError`, and deleting the `async with` too would silently remove the cap. Left in place; `asyncio` is required by 12 other call sites (`to_thread`, `wait_for`, `gather`, `TimeoutError`) regardless.
- Only caller of the removed method anywhere was this session's throwaway `/tmp/opencode/verify_lock.py`; it was repointed at `add_vulnerabilities_batch` before the regression sweep. No repository code, template, or test referenced it.

- Verification:
  ```
  python3 -m py_compile core/database.py core/network_scanner.py core/report_generator.py  -> clean

  [Fix9  template] classification-n-a present, classification-n/a absent,
                   .classification-n-a exists in style.css                         PASS
  [Fix10 get_ports]  inserted 8080,22,443,22 -> [22, 22, 443, 8080]               PASS
  [Fix10 get_vulns]  inserted LOW,Critical,HIGH,MEDIUM,critical ->
                     [('Critical','10.0.0.20',22), ('critical','10.0.0.20',8080),
                      ('HIGH','10.0.0.10',443), ('MEDIUM','10.0.0.10',22),
                      ('LOW','10.0.0.20',22)]                                     PASS
  [Fix10 report gen] same order via _get_vulnerabilities_data, grouped hosts
                     10.0.0.20 before 10.0.0.10, generate_report() writes a file  PASS
  [Fix11 add_vulnerability( ] 0 occurrences; def add_vulnerability: 0            PASS
  [Fix11 self.semaphore     ] 2 occurrences = definition + the guard at :106     NOT REPRODUCIBLE
  ```
  - Render check ran the real `executive_report.html` through Jinja2 with a placeholder connection (`remote_classification="N/A"`) and asserted on the emitted HTML, not on the template source.
  - Ordering checks ran against `DatabaseManager(":memory:")` with `initialize_tables()` and deliberately out-of-order inserts (ports 8080/22/443/22 across two hosts; severities `LOW`, `Critical`, `HIGH`, `MEDIUM`, `critical`), asserting the returned sequence, not just the presence of rows.
  - Regression sweep after the edits: `verify_batch` (ALL CHECKS PASSED — batch window 9.86 ms / 1 commit, FK rollback, wiring), `verify_lock` (ALL CHECKS PASSED — 25 concurrent iterations 0 rows lost, wide 200-row txn, smoke report ports 80,443 in order), `verify_score6` (SCORE CHECKS PASSED — unchanged 99.9 percentage-rounding artifact, keys intact), `verify_render` (ALL CHECKS PASSED — CSS inlining, risk/severity classes, XSS escaping).

This concludes all 25 items from the original code review. All Critical, Major, and Improvement items are resolved.

### Online CVE Lookup (CIRCL API) Integration & Connection Mapping Fix
- Files: core/online_cve.py (new), core/database.py, core/network_scanner.py, core/web_scanner.py, core/report_generator.py, reporting/templates/executive_report.html
- Status: implemented (additive layer; offline signature scanning unchanged)
- Change:
  - New `core/online_cve.py`: `parse_banner` extracts (product, version) from a service banner or `Server` header; `lookup_online_cves` queries `https://vulnerability.circl.lu/api/vulnerability/?vendor=…&product=…&per_page=25`, filters records client-side against their declared affected versions, and extracts severity/CVSS from CNA metrics then ADP metrics. `lookup_with_cache` is the shared cache-then-fetch entry point for both scanners. Unparseable banners and network/JSON failures return `[]` and never raise.
  - `core/database.py`: `cve_cache` table (banner key -> JSON results, 7-day TTL, `get_cached_cves`/`cache_cves`) and `online_cves` table (`host_id`, `cve_id`, `summary`, `severity`, `cvss_score`, `timestamp`) with `idx_online_cves_host_id`. `add_online_cves` returns early on an empty list, writes one `executemany` batch under `self._write_lock` with a UTC-ISO timestamp, and rolls back on error; `get_online_cves` JOINs `hosts`, filters `hosts.scan_id = ?`, and orders by severity rank, host IP, then `cvss_score DESC`.
  - `core/network_scanner.py`: enrichment runs sequentially after `add_host_with_ports` succeeds, only when `scan_id` is valid. Banners are deduped per host, each goes through `lookup_with_cache`, CVE IDs are deduped, and one `add_online_cves` call is made per host. The scanner owns a lazily created `aiohttp.ClientSession` (`_get_session`/`close`), closed by `scan_targets` in a `finally`.
- Connection mapping fix (same file):
  - `_scan_host_and_collect` is a new per-host helper that awaits `scan_host` and then `collect_and_store_active_connections` in that order. Both used to be separate work items, and the batch runner gathers a batch concurrently: for a remote host without credentials the collector set `status = "skipped"` and read `get_ports(scan_id)` back within milliseconds, before `scan_host` had finished storing the ports, so the derived-port fallback always saw an empty list. Sequencing the two steps removes the race while hosts still scan concurrently.
  - `_iter_work_items` now yields that combined helper for every target. It previously yielded connection collection only when credentials were supplied or the target was local, so `scanme.nmap.org`-style public scans never invoked the derived-port fallback at all. The now-unused `local_hostname` parameter and its `socket.gethostname()` resolution were removed.
  - The derived-port fallback filters `open_ports` with `if port_info["ip_address"] == target`. `get_ports(scan_id)` spans the whole scan, and `derived_ports` has no uniqueness constraint, so the unfiltered list would have inserted every port of the scan once per host (N hosts -> N copies). The filter scopes each row set to the host that produced it.
  - `core/web_scanner.py`: `check_headers` now returns `(findings, server_header)`; `scan_host` uses the raw `Server` value as lookup input, applies the same cache logic, and tracks `seen_cves` so multiple ports on one host do not duplicate rows.
  - `core/report_generator.py` / template: `_get_online_cves_data` (never raises) adds `online_cves` and `online_cves_count` to the template data; `executive_report.html` gains an "Online CVEs (CIRCL)" KPI card and an "Online CVE Findings (CIRCL)" table (Host IP / CVE ID / Severity / CVSS Score / Summary) using the existing `severity-tag {{ severity|lower }}` classes, with the empty state "No online CVE findings."
  - Every lookup/cache/DB failure is logged and swallowed: an API outage cannot fail a scan or a report.
- Design choices (deliberate):
  - **No negative caching.** Empty results are not written to `cve_cache`. `[]` is also what a failed or timed-out lookup returns, so caching it for 7 days would hide an API outage; only non-empty result sets are cached.
  - **`online_cves_count` is a separate KPI**, not added to `total_vulnerabilities` or the risk score. These are OSINT product/version matches; folding them in would double-count CVEs already covered by offline signatures and inflate the risk score.
  - **Client-side version filtering.** The CIRCL API indexes by (vendor, product) only and silently ignores a `version=` parameter, so the banner version is matched locally against each record's `containers.cna.affected[].versions[]` (first two components; records with no machine-readable versions are kept as product-level matches). Consequence: a product whose indexed records stop at an older range yields nothing, e.g. `nginx/1.18.0`.
- Verification:
  - `python3 -m py_compile core/online_cve.py core/database.py core/network_scanner.py core/web_scanner.py core/report_generator.py` -> clean; `executive_report.html` parses under Jinja2.
  - Mocked integration run against `DatabaseManager(":memory:")` with a fake aiohttp session (no real scan): network path stores one row for two ports sharing a banner, cache serves a second host with no HTTP call, API failure stores nothing and raises nothing, web path fetches from the `Server` header and caches it, report gains `online_cves`/`online_cves_count`, the table/severity class render, and the empty state appears for a scan without findings (22/22 checks passed).
  - Live smoke test (manual): `Apache/2.4.52` -> 5 findings (`CVE-2024-38476`, CRITICAL 9.8), `OpenSSH 8.9` -> 1, `nginx/1.18.0` -> 0 (older ranges only).
  - Connection-mapping check (mocked, `DatabaseManager(":memory:")`, no real scan): `_iter_work_items(["192.0.2.10"], …, credentials=None)` yields exactly one item; the combined helper scans before it collects; a remote unauthenticated host gets its two open ports in `derived_ports` with `collection_status = "skipped"`; a second host does not duplicate the first host's rows; a local host takes the live-collection path and adds no derived rows (11/11 checks passed). `python3 -m py_compile core/network_scanner.py` clean.

### Phase 1 hardening (v2.3.2): certificate inspection, ss parsing, CLI/file-system robustness

- Files: core/web_scanner.py, core/remote_collector.py, core/network_scanner.py, main.py, utils/logger.py, reporting/templates/executive_report.html, requirements.txt, .gitignore, docs/TODO.md
- Status: fixed (7 items, each with a failing test written before the fix)
- Change:
  - **1. TLS certificate inspection.** `check_ssl` asked for `writer.get_extra_info('sslobject')`; the stream transport exposes the TLS object as `'ssl_object'`, so the lookup returned `None` and the whole certificate-detail block never ran. Even with the right key, `getpeercert()` returns `{}` when `verify_mode` is `CERT_NONE`, so expiry and self-signed status could not be read from the dict form. The unverified probe now takes `getpeercert(binary_form=True)` and parses the DER with `cryptography` (`x509.load_der_x509_certificate`), reporting `not_after` and `days_left` on the finding and keeping the existing `expired_certificate` / `self_signed_certificate` types. The probe order is inverted (DER inspection first, verified classification second) so the date-bearing finding claims the `(host, port, type)` dedup key; the classification-only finding would otherwise silently drop the metadata. Day arithmetic is computed exactly once: `delta = expires_at - now`, `days_ago = int(-delta.total_seconds() // 86400)` when expired (with `days_left = -days_ago`), else `days_left = delta.days`. Both findings share that dict, which removes the "10 days ago" vs "-11 days left" split caused by `timedelta.days` flooring negative deltas.
  - **2. SSH `ss` parsing.** The collector's inline loop read `parts[5]` behind `len(parts) >= 5`, so a 5-column row raised `IndexError` and the `except` swallowed it, discarding every connection for that host. Parsing is now the pure module-level `parse_ss_output(text)` (no SSH, no I/O), using `split(maxsplit=6)` so a process name containing spaces survives. It maps UDP `UNCONN` to `UNCONNECTED` (defined, not `UNKNOWN`), reduces wildcard peer hosts (`*`, `0.0.0.0`, `::`, empty) to `remote_classification = "N/A"`, strips IPv6 brackets and scope ids before classification, and parses `users:(("name",pid=N,fd=M))` taking the first entry. Rows are skipped on short lines, unknown netid, missing `address:port` fields and unrecognised state, each with one truncated (80 char) `logger.debug`. `exec_command` is bounded with `timeout=15` and `ssh.close()` moved into `finally`, so the client is closed even when `connect()` fails; `RejectPolicy`/`known_hosts` behaviour and the output dict keys are unchanged.
  - **3. One error per bad port.** `typer.Exit` subclasses `RuntimeError`, so `except Exception` around `parse_ports` caught it and printed an empty `Error parsing ports: ` after the specific message; the web-ports wrapper additionally printed a generic second error. The web-ports call is no longer wrapped, `typer.Exit` is re-raised ahead of the generic handler, and the specific and "No ports specified" messages are kept.
  - **3b. Data directory fallback.** `get_app_data_dir()` raised `PermissionError` while being evaluated as an argument to `attach_file_handler`, aborting the scan before any output and before the command line was validated. It now tries the platform directory, then `~/.secappliance`, then `tempfile.gettempdir()/SecAppliance`, probing writability with a temporary file (creation alone succeeds on an existing read-only directory), creating with mode `0o700`, logging each fallback and warning when scan data lands in a temp location, and never raising. `get_db_path()`/`get_log_path()` share the resolved directory. `scan()` now validates ports, web ports and credentials before any filesystem access. `.gitignore` covers `*.db`, `*.db-journal`, `*.db-wal` and `/SecAppliance/`. The Windows doubled path (`SecAppliance\SecAppliance`, a `platformdirs` appauthor artefact) is recorded in `docs/TODO.md` rather than changed.
  - **4. Anchored service detection.** `"SSH" in banner.upper()` tagged `"Welcome to my sshop"` as SSH. `detect_service(banner)` is a pure function whose patterns are anchored with `^` and applied with `search()`: `^SSH-\d`, `^HTTP/\d`, `^220[ -].*\bE?SMTP\b` (checked before FTP, because both use 220 greetings), `^220[ -].*FTP`. The two duplicate port maps are merged into `PORT_SERVICES` (superset, same names), `DEFAULT_PORTS` holds the same 21 ports, `scan_host`/`scan_targets` default to it, `self.common_ports` remains as an alias, and `scan_port` prioritises banner detection > port map > `"unknown"` with the dead `elif` removed.
  - **5. Case-insensitive SLA.** The template compared `vuln.severity == 'Critical'`/`'High'`/`'Medium'`, but web findings are Title case and offline CVE rows are UPPER, so CVE rows fell through to the Low text and their tables carried no SLA guidance at all. Comparisons now use `vuln.severity|upper` (SLA strings unchanged; unknown severity still lands on Low), and one legend is added under each CVE table (offline and online), inside its `{% if … %}` block so a report without CVE findings has none. The legend deliberately uses `24h/72h/30d/90d` while the per-row callout keeps `24-hour SLA`/`72-hour`/`30-day`/`90-day`, so a per-row assertion cannot be satisfied by the legend.
  - **6. No ANSI off-terminal.** `ColoredFormatter` always prefixed ANSI codes and a reset, so piped and file output carried escape sequences. `use_color(stream, environ=None)` returns False when `NO_COLOR` is set and non-empty, when the stream exposes no callable `isatty`, or when `isatty()` is False. The formatter holds its handler's stream and returns the plain message when colours are inappropriate; the file handler's plain formatter is untouched and `rich`'s `Console` in `main.py` is not modified.
- Verification:
  - Each fix followed the same loop: read the file, write a test that fails for the stated reason, confirm the failure, apply the minimal fix, confirm the pass, then run the whole suite (174 → 252 passing, 1 POSIX-only test skipped on Windows). `pyflakes` reports no findings across `main.py`, `core/`, `utils/` and `tests/`.
  - **1**: three loopback TLS servers generated at test time (expired, self-signed, CA-signed/untrusted), port 0, socket closed in `finally`; asserts `not_after`, `days_left` and the rendered text. Tests written before the fix failed with `AssertionError: assert None` on `not_after`. An expired-and-self-signed certificate produces both findings sharing `days_left = -10` and "10 days ago" (a 10 day + 6 hour certificate), and a 20 day + 6 hour certificate reports "20 days left". Mutation checks: removing `ssh.close()` from `finally` and changing `timeout=15` to `30` each failed the intended test.
  - **2**: 18 canned-text cases (header, 5-column row, TCP ESTAB/LISTEN, UDP UNCONN, IPv6 incl. scope id, wildcard peers, process column, multiple users, empty and junk input) plus `_collect_ssh` wiring tested with a faked `paramiko.SSHClient` (no network): close-on-connect-failure, `exec_command` called with `timeout=15`, and `[]` returned without raising when parsing yields nothing. The garbage-line case exposed that a 6-token junk line parsed as a row; netid/addr/state validation was tightened. `caplog` asserts exactly one DEBUG record and an 80-char clip.
  - **3**: `CliRunner` with the module console redirected to a buffer (the real `Console` is bound to stdout at import and bypasses capture) asserts one `Error` line and exit 1 for `-p 99999`, `-w abc`, `-p 5-1`, and exit 0 for `--version`. Before the fix each bad input produced two lines, one of them the empty `Error parsing ports: `.
  - **3b**: `platformdirs.user_data_dir` monkeypatched to an unwritable path plus `-p 99999` gives exactly one `Error` line and exit 1 without any `get_log_path`/`get_db_path` patch; the fallback test asserts the resolved `~/.secappliance` path exists and a warning names it; the writability probe leaves the directory empty; on POSIX the temp fallback directory is `0o700` (skipped on Windows).
  - **4**: parametrized `detect_service` cases, `DEFAULT_PORTS` equality with the historical 21 ports, `PORT_SERVICES` covering every key/value from both former maps, and one `scan_port` run against a loopback server on port 0 sending `SSH-2.0-test` (closed in `finally`). Mutations: dropping the `^` anchor made `"Welcome to my SSH-2.0 server"` parse as SSH, and swapping the SMTP/FTP order made `"220 ftp.example.com ESMTP"` parse as FTP; both restored, `git diff` empty.
  - **5**: parametrized severities `Critical`/`CRITICAL`/`critical` → `24-hour SLA`, `High`/`HIGH` → `72-hour SLA`, `Medium`/`MEDIUM` → `30-day`, `Low` → `90-day`; a CVE report contains the legend, a scan without findings does not. Mutation: removing `|upper` from the Critical comparison failed the `CRITICAL` and `critical` cases.
  - **6**: `use_color` for tty/non-tty/`NO_COLOR` set/`NO_COLOR` empty/no `isatty`; a handler on `StringIO` renders no `\x1b[` at any of the five levels; a handler on a fake tty contains the level colour. Mutation: making `use_color` always True failed 9 tests including all five non-tty levels. Note: this host sets `NO_COLOR=1` globally, which is why the formatter correctly emitted plain text until the test cleared it — and `colorama.init()` does not affect the check, because its `StreamWrapper` delegates `isatty` to the wrapped stream (verified: `use_color(sys.stdout)` is False under a captured pipe).

### Phase 2 (v2.4.0): discovery, bounded concurrency, honest counts

- Files: core/network_scanner.py, core/web_scanner.py, core/database.py, core/report_generator.py, reporting/templates/executive_report.html, main.py, docs/smoke_test.py
- Status: implemented (6 items; each with a failing test written first)
- Change:
  - **2.1 Local addresses.** `is_local` only knew loopback names and the hostname, so the machine's own LAN address was treated as a remote target: an unauthenticated scan of your own host recorded `skipped` instead of taking the psutil path. `local_addresses()` now collects every AF_INET/AF_INET6 address from `psutil.net_if_addrs()`, strips IPv6 scope ids and normalises via `ipaddress`, and the result is cached for 60 s on `time.monotonic`. The lookup runs in a worker thread; a psutil failure falls back to the loopback names. `is_local_target` is unchanged.
  - **2.2 Bounded fan-out.** `scan_host` gathered one coroutine per port, so `-p 1-65535` created 65,535 tasks for a single host; `scan_targets` ran fixed batches that waited for their slowest host. Ports now flow through `_scan_ports`, a queue drained by `min(len(ports), per_host_workers)` workers, with per-port exceptions logged and skipped and results returned in port order. Hosts run under `host_concurrency` with a bounded task set that waits on `FIRST_COMPLETED`; cancellation cancels the children and `finally` closes the session.
  - **2.3 Host discovery.** `discover_host` probes the discovery ports concurrently, returns on the first answer and cancels the rest. A refused connection counts as alive (the RST proves a host is there); timeouts and EHOSTUNREACH/ENETUNREACH/ENETDOWN/ETIMEDOUT are dead. Discovery only runs when the target expands to more than one host, so a single IP behaves exactly as before. Dead hosts are not stored, not collected from and never receive credentials; alive hosts are stored with `is_alive=True` even when every scanned port is closed. `discovery_stats` is logged once and `--no-discovery`/`--discovery-timeout` are validated with the other arguments, before any filesystem access.
  - **2.4 Bounded reverse DNS.** `gethostbyaddr` only caught `herror`/`gaierror`, so a bare `OSError` escaped before the DB write and the host vanished from the report; the lookup was also unbounded. `resolve_hostname` runs the resolver in a daemon thread under `asyncio.wait_for(dns_timeout)` and a `dns_concurrency` semaphore, and returns the IP for any failure, empty or "Anonymous" answer. Daemon threads matter: executor threads are non-daemon, so `asyncio.run()`'s `shutdown_default_executor()` would wait for a hung resolver after the report was printed.
  - **2.5 Web scan selection.** The web scanner walked every stored host and every requested web port sequentially, spending full TLS/HTTP timeouts on closed ports. `DatabaseManager.get_open_port_numbers` returns `{host_id: {ports}}` in one query; each host is tested on `(requested ∩ open) ∪ (requested − scanned_ports)`, where `scanned_ports` lets `-p 1-1024 -w 8080` still check 8080. Dead hosts and hosts with no candidates are skipped without a network call, hosts run concurrently under `web_concurrency`, and one failing host cannot cancel the others.
  - **2.6 Honest counts.** "Hosts Scanned" counted every stored host, which conflates "addresses examined" with "hosts that answered". `scans.hosts_probed` is added with the existing `_ensure_column` migration (existing rows stay NULL), written by `NetworkScanner` as the probed count (or the number handled when discovery is off), and the report shows **Hosts Alive** (stored hosts with `is_alive`) and **Hosts Probed** (the new column, falling back to the stored host count when NULL).
- Verification:
  - Same loop as Phase 1: failing test first, then the minimal fix, then the full suite. 287 → 299 tests passing (2 POSIX/platform skips). `pyflakes` clean across `main.py`, `core/`, `utils/`, `tests/`.
  - **2.1**: faked `psutil.net_if_addrs` — own LAN IP local, a neighbour not; `fe80::1%eth0` matches `fe80::1`; psutil raising still reports loopback as local; two calls inside 60 s enumerate once and a 61 s gap refreshes. Mutation (no scope stripping) failed the IPv6 test. The cache fixture resets before and after each test, and all seven tests pass run individually in reverse order (no order dependence).
  - **2.2**: 65,535 ports on one host — max simultaneous `scan_port` calls ≤ `per_host_workers`, all 65,535 performed, task count bounded; 40 hosts with `host_concurrency=4` — ≤4 in progress, all processed; one raising port loses nothing. Two cancellation tests (mid port scan, mid 20-host fan-out) assert `CancelledError` propagates, no task survives, and the session is closed. Mutation: unbounded `gather` failed with `assert 65535 <= 32`; dropping the cancel handling failed both cancellation tests with leaked tasks.
  - **2.3**: loopback servers on port 0 for the open case; a deterministic fake for the refused case (this host's firewall drops the SYN to a closed loopback port, so that variant skips with a stated reason); timeout/unreachable fakes return in well under the timeout; the first answer wins with no leaked probe tasks; a faked /24 with 5 alive hosts stores exactly those 5 and reports `{"probed": 254, "alive": 5}`; `discovery=False` stores all 254 without probing; a single IP never probes; a dead host with credentials never constructs `RemoteCollector`. Mutations: treating a refusal as dead failed the refused test; removing the single-target skip failed `assert 1 == 0`.
  - **2.4**: hostname returned; `herror`, `gaierror`, bare `OSError` and `ValueError` all fall back to the IP; `"Anonymous"`, empty and `None` answers fall back; a `time.sleep(0.5)` resolver with `dns_timeout=0.1` returns in under 0.4 s; 50 concurrent lookups never exceed `dns_concurrency`; `scan_host` stores the host with `hostname == ip` when the resolver raises `OSError`. A real subprocess test patches the resolver to sleep 30 s and asserts the interpreter exits in under 3 s. Mutation: narrowing the except back to `(herror, gaierror)` failed four tests; restoring `run_in_executor` made the subprocess test time out.
  - **2.5**: real temporary database plus a fake `scan_host` — only open-and-uncovered ports tested; uncovered ports tested when the range did not cover them; dead hosts and candidate-less hosts produce zero calls; `scanned_ports=None` tests every requested port; 30 hosts at `web_concurrency=4` never exceed 4 in flight; a failing host still leaves 29 findings. Mutations: dropping the "− scanned_ports" term failed the uncovered-port test; removing the semaphore failed with "30 hosts at once".
  - **2.6**: a database created with the v2.3.2 `scans` schema opens, gains the `hosts_probed` column and keeps NULL on the existing row; a report with 254 probed and 5 alive shows both numbers under their labels; NULL probed falls back to the stored host count; a scan with 2 of 4 hosts dead reports `total_hosts_alive == 2`. `docs/smoke_test.py` still passes unchanged (single target, so discovery is skipped) and gains an optional `--multi` mode for `127.0.0.1/30`.

### Phase 3 hardening (v2.5.0): coverage, migrations, scope, honest reporting

- Files: core/database.py, core/network_scanner.py, core/web_scanner.py, core/report_generator.py, main.py, utils/scope.py, utils/rate_limit.py, reporting/templates/executive_report.html, README.md, docs/smoke_test.py, .gitignore
- Status: implemented (11 items, each with a failing test written first)
- Change:
  - **3.0 Coverage patch.** Phase 2 added `record_hosts_probed`, `get_open_port_numbers` and the `hosts_probed` read path; the first attempt to raise `database.py` coverage added tests for methods that were already covered, so the report did not move. Inspecting `coverage report -m` showed the real gaps were the "not connected" guards and the connect-failure path; tests for those took `database.py` from 71% to 77%.
  - **3.1 Schema migrations and per-host connections.** Schema changes used an ad-hoc `_ensure_column`. They now go through `schema_version` plus an ordered `MIGRATIONS` list; each migration runs in its own transaction under the write lock, a failure rolls back its partial changes, leaves the version untouched and raises naming the migration. Existing databases are adopted from version 0 (so the baseline column-ensure is idempotent for v2.3.2 and v2.4.0 files) and fresh databases run every migration. Migration 2 adds `active_connections.host_id` and its index; `scan_host` now returns the host id, which flows into `add_active_connections`, and the report gained a **Host** column. The index is created only inside migration 2 — creating it in `initialize_tables` failed with `no such column: host_id` on an adopted database.
  - **3.2 Credential guard.** With `-u`, the same credentials went to every host in a range. The CLI now refuses a range unless `--creds-all-hosts` is given (before the password prompt and before any filesystem access), and even then credentials are only sent to a host whose auth port (22 for SSH, 5986 for WinRM, 5985 with `--allow-insecure-winrm-http`) was scanned and found open. Those hosts record `no_service` and the report states that nothing was sent. Unscanned auth ports and single-host targets keep the previous behaviour.
  - **3.2b Multi-host detection and pre-migration backups.** The guard used `num_addresses > 2`, which treated a `/31` as single-host even though both addresses are usable; `is_multi_host` now counts with `itertools.islice(network.hosts(), 2)` and is shared by the guard and the discovery rule. Before migrating an existing database, a copy is taken with sqlite's backup API (in a thread, never overwriting) to `<name>.bak-v<old_version>`.
  - **3.3a Scope controls.** New pure module `utils/scope.py`: `parse_excludes`/`is_excluded` (address or CIDR, `strict=False`), `count_hosts` (stops at limit+1 so a /8 with `--max-hosts 10` returns immediately) and `is_internal_target` (whole-network containment in the internal ranges; `0.0.0.0/0` and `10.0.0.0/7` are external, `localhost` is internal). CLI validation order is ports, web ports, discovery timeout, max-hosts sign, excludes, authorization, credential guard, excluded-target, max-hosts count — all before filesystem access. The guard deliberately looks at the target before excludes, so an exclusion can never widen credential use.
  - **3.3b Rate limiting.** `utils/rate_limit.py` adds a token bucket (`burst = max(1, ceil(rate))`, injectable clock/sleep). `acquire()` reserves under a lock, computes the wait, **releases the lock and then sleeps**, and refunds the token if cancelled. One limiter is shared by both scanners; it is acquired once before each new connection attempt — `scan_port` (before the global semaphore, so a throttled task never holds a slot), each discovery probe, one per credentialed host, the TLS probe, each HTTP GET including the insecure retry, and both `check_ssl` connects.
  - **3.3c Operator and scope.** Migration 3 adds `scans.operator` and `scans.scope_json`. `--operator` (default: OS user, control characters stripped, 64 chars) is recorded, and `build_scope` builds the stored scope from exactly 16 keys — never the username, the password, or anything else from the environment. The report header shows the operator and a Scope table (`0` renders as "unlimited", old rows as "not recorded").
  - **3.4a One findings list.** The risk score counted web findings + offline CVEs + port recommendations while totals counted only the first two. `normalize_severity` and `build_findings` now produce a single list (web, CVE, port — the last deduplicated per `(ip, port, title)`) and total, breakdown, percentages and score all derive from it; the old `all_severities` list is gone. Weights, the ×1.5 factor, the 100 cap and the grade thresholds are unchanged; online CVEs stay out of totals and score.
  - **3.4b Grouped recommendations.** Port findings carry the signature text, and `build_recommendations` groups them by `(title, severity)`, sorts targets numerically by address then port (unparseable hosts last), keeps 20 and counts the remainder. The template renders one card per group with description, remediation and the affected targets.
  - **3.4c Honest states.** `report_state(total_findings, alive_hosts, open_ports_total)` picks between `has_findings`, `no_hosts`, `no_ports` and `no_findings`; the "Excellent Security Posture" block is replaced by three factual states under "Findings Summary". A scan that is `failed` or `running` shows "This scan did not complete; results are partial.", and the online CVE section always states that those matches are excluded from the score and totals.
- Verification:
  - Same loop as before: read the file, write a failing test, confirm the failure, minimal fix, confirm the pass, then the whole suite. 388 → 436 tests passing (2 platform skips). `pyflakes` clean across `main.py`, `core/`, `utils/`, `tests/`.
  - **Honest notes (failures found while verifying):**
    - The secrets test committed in 3.3c **could not fail**: it never exercised the credentialed path, wrote its own placeholder log and never touched the username or password. It was rewritten to run the real CLI scan with fakes and to grep all five places (scope_json, operator column, HTML, log, `.db`/`.bak` bytes); four mutations (password in scope, password logged, username in operator, username in HTML) each made it fail.
    - Mutation checks initially "passed" because the mutation itself silently failed to apply under shell quoting. Mutations are now written as script files outside the repository; that mistake was caught and all affected mutations were re-run.
    - A test of "same host sorts by port" was impossible as written (ports 445 and 3389 have different titles, so they are separate groups); it was replaced with a hand-built findings list sharing one title.
    - Mutation coverage where the spec expected two failures but only one occurred is reported rather than papered over: reordering `alive_hosts` before `total_findings` fails the `report_state` table case, but the "web finding with zero open ports" scenario still has an alive host, so it cannot detect that ordering.
    - Mutation results, all run against committed code and restored afterwards (`git diff` empty): unbounded `gather` failed with `assert 65535 <= 32`; removing the cancel handling failed both cancellation tests; holding the limiter lock during sleep now **fails in ~7 s with `TimeoutError`** instead of hanging; a no-op limiter, a dropped refund and an `acquire` inside the semaphore each failed their target tests; `num_addresses > 2` failed the `/31` case; no-scope-stripping failed the IPv6 `is_local` test; skipping the version bump, `host_id=None`, a missing dedup and a missing migration rollback each failed the migration/connection tests.
  - **Real migration check (not fixtures):** a v2.4.0 worktree under the same data directory produced a database with no `schema_version`; opening it with v2.5.0 created `<name>.bak-v0` (old schema, no `operator`), applied migrations to version 3, kept the old scan readable with equal host/port counts, and rendered a report for the old scan id showing "not recorded" for operator and scope.

### Phase 4 TLS hardening (v2.6.0): data directory, certificates, protocols, ciphers, limitations

- Files: core/tls_scanner.py (new), core/web_scanner.py, core/database.py, core/report_generator.py, main.py, config/signatures.json, reporting/templates/executive_report.html, reporting/templates/style.css, README.md, CHANGELOG.md, docs/smoke_test.py, .gitignore, .gitattributes, pytest.ini
- Status: implemented (5 items, each with failing tests written first)
- Change:
  - **4.0 `SECAPPLIANCE_DATA_DIR`.** The data directory could only be redirected by monkeypatching, and on Windows `LOCALAPPDATA` does not redirect `platformdirs`. The variable is read first; blank values are ignored; `~` and relative paths are resolved; the directory is created with mode `0o700` and write-probed. An unusable value raises `DataDirError` and the CLI prints exactly one error — it never falls back silently, because that would hide where scan data went. Argument validation still runs before any filesystem access, so a bad `-p` never creates the directory.
  - **4.1a Certificate analysis.** New pure module `core/tls_scanner.py`: `analyze_certificate` returns key type/size, signature algorithm, SANs, validity and `days_left` (computed once), and `certificate_findings` reports expired, expiring within 30 days, self-signed, weak key (RSA < 2048, EC < 224, DSA), weak signature (SHA-1, MD5) and hostname mismatch. Hostname matching runs **only for hostname targets** (single-label wildcard, CN only when there is no SAN): the previous verified probe against a bare IP reported `hostname_mismatch` for almost every healthy certificate.
  - **4.1b TLS protocol versions, three states.** `scan_protocols` probes TLS 1.0–1.3 and returns `accepted`, `rejected` or `not_testable` per version. A baseline handshake runs first (a flaky or non-TLS port makes every version `not_testable`, never `rejected`), and a cached self-test checks that this machine's OpenSSL can speak TLS 1.0/1.1 before the target is touched. `classify_handshake_error` separates a server rejection from a local or unknown error; only a server rejection counts as `rejected`. Findings: `tls_1_0_enabled`, `tls_1_1_enabled`, `no_modern_tls`. SSLv3 is deliberately not probed.
  - **4.1c Weak cipher groups.** `scan_ciphers` probes NULL, EXPORT, RC4, DES, 3DES and anonymous suites with a client pinned to TLS 1.2. It runs only when the baseline succeeded **and** TLS 1.2 was accepted (otherwise every probe would fail and look like a rejection); groups the local OpenSSL cannot offer return `not_testable` without contacting the target; and `accepted` requires the negotiated cipher (`ssl_object.cipher()`) to belong to the requested group, because an offered cipher is not proof of a negotiated one. Six new signatures (`weak_cipher_null/export/anon/rc4/des/3des`) carry the evidence in the finding text.
  - **4.1d Scan limitations.** Checks that could not run (TLS 1.0/1.1 and cipher groups unavailable locally, TLS 1.2 not confirmed, a failed baseline, and the static "SSLv3 and TLS 1.3 cipher suites are not tested") were only logged, so a report with no findings implied the checks passed. Migration 4 adds `scans.notes_json`; `WebScanner.limitations` is stored in a `finally` (so a web scan that fails part-way still records them), and the report shows a "Scan limitations" box with the stored entries. Notes are stripped, de-duplicated, sorted, clipped to 300 characters and capped at 20 (the remainder collapses into "and N more limitations"); they never change totals, score or the empty-state wording. Stored text is autoescaped.
- Verification:
  - Same loop as before: read the file, write a failing test, confirm the failure, minimal fix, confirm the pass, then the whole suite. 448 → 526 tests (2 → 0 platform skips on Linux). `pyflakes` clean across `main.py`, `core/`, `utils/`, `tests/`. Coverage 84% overall; `core/tls_scanner.py` 89%.
  - **Python 3.11 / 3.12 / 3.13:** the full suite passes on all three (526 tests each). The first real 3.11 run found one failure: `test_scan_port_acquires_before_the_semaphore` counted exactly one event-loop tick, and 3.11 schedules tasks differently from 3.13. The product code was correct; the test now waits (bounded) for the second port to start, and the mutation that moves `acquire` inside the semaphore still fails it.
  - **Honest notes:**
    - Weak-key, SHA-1 and EC-192 rules are exercised through stub facts only, because the `cryptography` backend refuses to build such certificates; RSA-1024 certificates also cannot be served by modern OpenSSL. TLS 1.0/1.1 and RC4/EXPORT/DES/3DES results depend on the machine's OpenSSL, which is exactly why those results are `not_testable` rather than clean.
    - Cipher-test fakes had to stub the client-context builder: on modern OpenSSL a context for RC4 cannot be built at all, so tests that pretend the group is offerable would otherwise fail for an unrelated reason.
    - Mutations (run in a scratch copy, never against uncommitted work): skipping the TLS 1.2 precondition, contacting the target for an empty group, accepting without the group check and reporting non-accepted groups as findings each failed their target test; dropping migration 4, `|safe` on notes, an always-visible block, recording outside `finally` and removing the 20-entry cap each failed theirs.
    - Test certificates and keys are written only inside the pytest working directory; an earlier version of the TLS tests had left `tmp*.pem` files in the repository, so `*.pem`, `*.key`, `*.crt`, `*.p12` and `*.pfx` are now ignored.
  - **Real end-to-end run:** a loopback TLS server (self-signed certificate for `localhost`, expiring in 10 days, `Server: Apache/2.4.49`) scanned with `python main.py -t 127.0.0.1 -p <port> -w <port> --offline`: the report lists the self-signed and expiring-soon findings with the evidence inline, a "Scan limitations" box naming the cipher groups this machine cannot test plus the static SSLv3/TLS 1.3 note, and the database ends at schema version 4 with the same notes in `scans.notes_json`.

### Packaging + presentation (Unreleased): pyproject, console script, sample report

- Files: pyproject.toml (new), MANIFEST.in (new), core/__init__.py, utils/__init__.py, config/__init__.py, reporting/__init__.py, reporting/templates/__init__.py (new), tests/test_packaging.py (new), README.md, CHANGELOG.md, docs/TODO.md, docs/sample-report.html (new), docs/report-screenshot.png (new), docs/release-notes-v2.6.0.md (new), .gitignore
- Status: implemented (packaging tests written first: 6 of 7 failed before pyproject.toml existed, all pass after)
- Change:
  - **Installable distribution.** The scanner could only be run from a clone (`python main.py` after `pip install -r requirements.txt`). `pyproject.toml` (setuptools) now declares the project with the version single-sourced from `main.__version__`, the pinned runtime dependencies identical to `requirements.txt`, and a `secappliance = "main:app"` console script, so `pip install .` and `pipx install git+https://...` work. `requirements.txt` and `python main.py` are unchanged.
  - **Layout kept deliberately.** `main.py` installs as a top-level module and `core/`, `utils/`, `config/`, `reporting/` as sibling top-level packages (new `__init__.py` files; `config/signatures.json` and `reporting/templates/*` declared as package data). That mirrors the repository, so `core/report_generator.resource_path()` and `core/web_scanner._resolve_path()` — both relative to `Path(__file__).parent.parent` — resolve identically in a checkout, in site-packages, and under the PyInstaller `_MEIPASS` path. No scanner code changed; `SecAppliance.spec` needed no update.
  - **README accuracy.** The README said the offline CVE signatures were bundled in `config/signatures.json`; they are the 7 hardcoded entries in `core/vuln_lookup.py`, and `signatures.json` holds header/port/SSL finding rules. The CVE Data Sources section, the CVE limitations list and the architecture tree now say so. Installation docs gained the pipx/pip option, and a sanitized sample report (`docs/sample-report.html`, loopback offline scan, generic operator) plus a screenshot of it are embedded near the top.
  - **Release notes draft** for the existing `v2.6.0` tag (`docs/release-notes-v2.6.0.md`), taken from the CHANGELOG. Its install section uses clone + venv because the `v2.6.0` tag predates `pyproject.toml`.
- Verification:
  - `tests/test_packaging.py` (7 tests, offline): metadata, dynamic version source, dependencies identical to `requirements.txt`, console script, packages + package data declared, `__init__.py` presence, runtime data files present. Suite total 526 → 533.
  - Clean-venv acceptance: `pip install .` into a fresh venv installed `secappliance-2.6.0`; from a directory outside the repo, `secappliance --version` printed `SecAppliance 2.6.0` and a loopback offline scan (expired self-signed TLS + OpenSSH banner servers, temp `SECAPPLIANCE_DATA_DIR`) completed with exit 0 and generated the HTML report that became `docs/sample-report.html` (self-signed + expired findings, CVE-2016-6210, scan-limitations box, offline-mode note; no hostname, username or local paths in the file).
  - Wheel and sdist contents inspected: `config/signatures.json`, `reporting/templates/executive_report.html` and `style.css` are present in both.
  - `pyflakes` clean across `main.py`, `core/`, `utils/`, `tests/`; `py_compile` clean.
  - **Honest note:** one pre-existing test, `test_fallback_dir_is_created_with_mode_0700`, fails when the suite runs inside a setgid workspace directory (mode `2770`): created directories inherit the setgid bit and group permissions (`0o2700`), so the exact `0o700` assertion cannot hold there. The same test passes from a plain `/tmp` checkout, and no code in this change touches data-directory creation. The full suite was therefore verified from a `/tmp` copy of the branch.

### Phase 2 output formats (Unreleased): JSON/SARIF reports, --fail-on, recommendations fix

- Files: core/report_generator.py, main.py, tests/test_output_formats.py (new), tests/test_recommendations.py, README.md, CHANGELOG.md, docs/TODO.md
- Status: implemented (tests written first: the new test module failed at collection on the missing builders, and the SARIF port-suffix rule test failed before the slug fix; all pass after)
- Change:
  - **`--format html|json|sarif|all`** (default `html`, byte-for-byte the previous default path). `HTMLReportGenerator.generate_reports()` prepares the template data once and writes every requested format with one `Report_<scan_id>_<timestamp>` stem; `generate_report()` remains as the HTML-only wrapper. JSON (`build_json_report`, `schema_version: 1`) and SARIF 2.1.0 (`build_sarif_report`) are pure builders over that same template data, so findings/totals/breakdown/risk score cannot disagree between formats. The template data now also carries the findings list, raw scope record and scan timestamps for the builders; the HTML template ignores them.
  - **SARIF mapping.** Rules are deduplicated by finding title with stable slug ruleIds (the " on Port N/HTTPS" suffix web titles embed is stripped, so one issue on several ports is one rule); CRITICAL/HIGH → `error`, MEDIUM → `warning`, LOW/INFO → `note`, with the real severity in rule/result properties. Network findings have no source file, so the result location is the affected `ip:port` as the artifactLocation URI plus a logicalLocation, with no region — no fabricated paths or line numbers. Scan limitations travel in run properties.
  - **`--fail-on critical|high|medium|low`** (case-insensitive). Reports are written first, then the process exits 2 if any finding is at or above the threshold (`findings_at_or_above`), 0 otherwise; 1 stays usage/scan errors. `--format`/`--fail-on` are validated with the other arguments, before any filesystem access.
  - **Recommendations quirk fixed.** `build_recommendations` grouped port-exposure findings only, so the sample report (expired + self-signed + CVE findings) showed "No specific recommendations identified…" despite 3 findings. `build_findings` now carries description/remediation for web and CVE findings too (CVE findings also gained their port), and recommendations group every finding by issue title (port suffix stripped) with affected `ip:port` targets. The old test asserting web/CVE findings create no cards was replaced with the regression test for the new behavior.
- Verification:
  - `tests/test_output_formats.py` (34 tests): format/fail-on parsing and pre-filesystem rejection, threshold counts, JSON structure + totals matching template data, SARIF structure/rule dedup/level mapping/port-suffix stripping, no credentials in JSON/SARIF, `generate_reports` file naming and totals, HTML-only default unchanged. Suite total 533 → 567.
  - Full suite: **567 passed** from a `/tmp` copy with setgid bits stripped (the known `test_fallback_dir_is_created_with_mode_0700` setgid-workspace failure mode; it passes there and is unrelated to this change). `pyflakes` clean; `docs/smoke_test.py` passes.
  - **Real end-to-end run:** loopback expired-self-signed TLS + OpenSSH_7.2p2 banner servers scanned with `--offline --format all`: one stem, three files; JSON summary 3 findings (1 HIGH, 2 MEDIUM), recommendations list all three issues, SARIF rules `ssl-certificate-expired`/`self-signed-ssl-certificate`/`cve-2016-6210` with `error`/`warning`/`warning` results located at the loopback `ip:port` URIs, and the HTML no longer contains the "No specific recommendations" text. `--fail-on high` exited 2; `--fail-on critical` exited 0.

### Phase 3 detection depth (Unreleased): ranges, CPE, KEV/EPSS

- Files: core/versioning.py (new), core/enrichment.py (new), core/vuln_lookup.py, core/online_cve.py, core/database.py (migration 5), core/report_generator.py, config/cve_signatures.json (new), reporting/templates/executive_report.html, pyproject.toml, tests/test_detection_depth.py (new), README.md, CHANGELOG.md, docs/TODO.md
- Status: implemented (tests written first: new module failed at collection on the missing versioning module; storage/report tests failed on missing fields; all pass after). Service probes for silent banners deferred honestly — the web scanner already issues HTTP GETs; adding polite probes to the port scanner is left as a TODO rather than rushed.
- Change:
  - **Version engine.** `core/versioning.py` parses/compares banner versions numerically with suffix rules (`7.2p2` > `7.2`, `1.1.1k` > `1.1.1j`, pre-releases before release, distro `-` suffixes ignored) and evaluates affected ranges (`introduced`/`fixed`/`last_affected`). Text-prefix comparison is gone.
  - **Offline DB as data.** The 7 hardcoded signatures moved to versioned `config/cve_signatures.json` (schema/db version + date in every report, shipped as package data). Ranges encode only what the original signatures claimed plus the fixed bound their remediation stated; multi-branch CVEs (Samba) are narrowed to the named branch so patched siblings are not flagged. Missing/corrupt DB = zero signatures + a scan limitation, never a silent clean. Fixed versions no longer match (OpenSSH 9.6p1 produces no CVE-2016-6210).
  - **Online matching.** CIRCL records match on CPE version, `versions[]` ranges (`lessThan`, `through X`, `< X`, `X through Y`) or exact version — high confidence, labelled `cpe`/`range`/`exact`. Records with no machine-readable versions stay as low-confidence `product` matches, labelled. `nginx/1.18.0` vs `through 1.6.2` correctly does not match; `1.18.1` no longer matches a `1.18.10` record. Banner parsing + CPE vendor/product map extended to IIS, vsftpd, Exim, Postfix, Samba, MySQL.
  - **KEV + EPSS.** Matched online CVEs enriched from CISA KEV and FIRST EPSS (7-day file cache in the data dir, bounded timeouts, fail-open to unknown/`None`, never invented). Stored via migration 5, shown in HTML/JSON, known-exploited sorts first in storage, lookup results and recommendations. Enrichment runs only inside the online lookup path; `--offline` makes zero network calls (existing offline tests still assert the CIRCL layer is never called).
- Verification:
  - `tests/test_detection_depth.py` (43 tests): version edge cases, range in/out, DB load + corrupt/missing fallback, CPE/range/exact/product fixture matching incl. the nginx no-match, KEV/EPSS enrichment + cache + 503 degradation, DB round-trip with KEV-first ordering, JSON/SARIF field surfacing. Suite total 567 → 610, all passing from a `/tmp` copy with setgid stripped; `pyflakes` clean; `docs/smoke_test.py` passes. Two existing tests updated for the intentional spec change (prefix matching removed; schema version 4 → 5).
  - **Real end-to-end runs:** loopback `--offline --format json` scans — OpenSSH_7.2p2 banner yields CVE-2016-6210 with `match_type: range`, `matched_version: 7.2p2`, signature DB 2026.12.12 in the JSON; OpenSSH_9.6p1 yields no offline CVE. Wheel inspected (`config/cve_signatures.json`, `core/versioning.py`, `core/enrichment.py` present) and installed to a clean target outside the repo: signature DB loads and range matching works from the installed copy.

## Phase 4 — credentialed collection hardening (2026-12-12)

Problem: `core/remote_collector.py` was at 60% coverage with the WinRM path
essentially untested; the WinRM endpoint interpolated the target verbatim,
producing invalid URLs for IPv6 (`https://2001:db8::10:5986/wsman`); SSH
supported password auth only; and transport exceptions / remote stderr were
logged verbatim, so a server echoing the credential would write it to the log.

Fix: `winrm_endpoint()` brackets IPv6 literals (zone ids percent-encoded);
`--ssh-key`/`--key-file` key auth validated before filesystem access, with
agent/key discovery disabled; `_scrub()` removes the password from every
collector error log line. Credential audit: scope record, reports and DB
writes carry no password, username, or key contents (key path appears only
in its own validation error).

Verified: 28 new tests written first (11 failed before: IPv6 endpoints,
secret scrubbing, key auth, CLI validation), mocked `winrm.Session` and
paramiko client covering success/single-dict normalization, auth failure,
timeout, malformed JSON/output, HTTPS-vs-HTTP and cert-validation flags.
Collector coverage 60% -> 91%.

## Phase 5 — CI & supply-chain hardening (2026-12-12)

Problem: CI proved only Ubuntu + pytest; no lint, dependency audit,
coverage floor, type checking, or Dependabot config, and SARIF output had
never been validated against the official schema.

Fix: `quality` job (ruff E4/E7/E9/F/B with the Typer `B008` idiom ignored
in `main.py` only; mypy gradual scope versioning/enrichment/scope, made
clean by fixing the findings; pip-audit on both pinned requirement files;
coverage gate floor 84% vs 86.3% measured). Windows + macOS test jobs
added (Python 3.13); smoke tests stay Linux-only. Dependabot weekly for
pip and github-actions. Official SARIF 2.1.0 schema vendored under
`tests/fixtures/` and validated offline with jsonschema.

Verified locally: ruff/mypy/pyflakes clean, pip-audit "No known
vulnerabilities found", 640 tests passing with coverage gate reached,
YAML parsed. Windows/macOS jobs and the pip-audit network call are
CI-only until the first run on GitHub.

## Phase 6 — Online opt-in + v3.0.0 release prep (2026-12-12)

Problem: online CVE lookup was on by default, so banner/version strings
left the machine unless the operator remembered `--offline` — the wrong
default for a security tool, and the last item in the 9/10 upgrade plan.

Fix: `--online` opt-in (`resolve_online_enabled`); default and explicit
`--offline` both run fully offline (scanners, DB `create_scan` default
and report fallback all flipped to offline), `--online --offline` is
rejected before any filesystem/scan work, reports record `cve_mode` and
a Scan Limitations note that online CVE/KEV/EPSS were not queried.
Warning when the password comes from `SECAPPLIANCE_PASSWORD`. Version
3.0.0, CHANGELOG Breaking section with migration note, README privacy
sections rewritten, sample report/screenshot regenerated from a default
(offline) loopback scan in an isolated network namespace (clean
active-traffic section), `docs/release-notes-v3.0.0.md` drafted.

Verified: 6 new tests written first (collection failure before
implementation) covering the flag matrix, default/--offline zero-online
(scanner kwargs, DB mode, limitations note, JSON mode), --online
enabling, and conflict rejection with no data dir created; two existing
tests updated for the intentional default change. 646 tests passing,
ruff/mypy/pyflakes clean, smoke + --tls pass, E2E default loopback scan
found CVE-2016-6210 offline with `cve_mode: offline` in JSON.

## Audit Phase A — scope enforcement (2026-12-12)

External audit findings SEC-01..04 and NET-02, each verified against the
code at ef911a2 before fixing. Tests first: tests/test_audit_phase_a.py
(35 tests, 14 failing before the fix; the two SEC-04 hang cases were not
run pre-fix) plus tests/test_integration_phase_a.py (2 end-to-end CLI
tests: hostname resolution + exclusion -> banner scan -> web/TLS ->
offline CVE -> HTML/JSON/SARIF -> --fail-on exit -> limitations; and
single-target web-only + redirect rejection combined).

- SEC-03: `_validate_target_sizes` compared `prefixlen >= 16`, IPv4 logic
  that let an IPv6 /64 through to indefinite enumeration. Now rejects by
  address count (>65,536, either family) unless `--force`, with the
  estimated count in the message.
- SEC-04: `count_hosts` enumerated every address when exclusions were
  present, and ran before size validation, so a fully excluded /8 (or
  IPv6 /64 with any exclusion) hung. Now interval arithmetic over the
  exact `hosts()` interval (v4 /31-/32 and v6 /127-/128 semantics kept),
  capped at limit+1; verified against brute force on small networks.
- SEC-01: `check_headers` used `allow_redirects=True` with no scope data,
  so a target could bounce the scanner to loopback/metadata/internal
  services and headers were attributed to the original URL. Now manual
  hops (max 5, loop detection): same host+port (or http->https:443)
  followed; anything else only when the destination resolves inside the
  authorized target scope, is not excluded, and the port was requested.
  Rejected hops are never contacted, are recorded as limitations, and
  findings carry the final URL. Cert-retry-without-verification preserved.
  Residual: an approved different-hostname redirect is re-resolved by
  aiohttp when connecting (TOCTOU window); IP-literal destinations have
  no such window.
- SEC-02: `is_excluded` returned False for hostnames and every connection
  re-resolved, so exclusions were bypassed and DNS could change mid-scan.
  Hostname targets now resolve once (A+AAAA), excluded addresses are
  dropped (all-excluded is an error), connections pin to approved IPs,
  the original hostname is stored on the host record, and the resolution
  is recorded in scope (`resolved_addresses`) and limitations. The CLI
  resolves early when exclusions/--max-hosts apply and hands the same
  pinned answer to the scanner. Design decision: HTTP Host/TLS SNI use
  the pinned address, not the original hostname — aiohttp cannot pin an
  address while presenting a different SNI without a custom connector,
  and scope safety was prioritized; virtual-hosted sites may therefore
  return their default vhost. A hostname resolving to several addresses
  also enables the credential auth-port guard.
- NET-02: single-target `is_alive` came from the selected ports only and
  the web scanner skipped not-alive hosts before its uncovered-port
  logic, so `-p 22 -w 8080` never assessed 8080. Not-alive hosts now
  still get uncovered web ports assessed; covered-and-closed ports stay
  skipped (existing selection test unchanged).

## Audit Phase B — detection correctness (2026-12-12)

External audit findings TLS-01/02/03/04, WEB-01/02/03, INV-01/02 and
CVE-01/03, each verified against the code before fixing. Tests first:
tests/test_audit_phase_b.py (51 tests, 37 failing before the fix) plus
tests/test_integration_phase_b.py (end-to-end CLI: scope -> distro-suffix
banner -> invalid HSTS + CSP frame-ancestors headers -> certificate
expired 12h ago -> offline CVE medium confidence + mocked online layer
-> HTML/JSON/SARIF -> --fail-on critical exit -> limitations).

- TLS-01: `days_left` floored sub-day expiry to 0, so a certificate
  expired 12h ago read as "expiring soon" (Low). Facts now carry an
  explicit `expired` bool from the exact timestamp; day counts are
  display-only (minimum 1 day ago). Boundaries -1s..+24h tested.
- TLS-03: `not_before` was extracted but never used. Facts carry
  `not_yet_valid`, activation/check timestamps and days until start;
  new `not_yet_valid_certificate` signature (High); the verified-
  handshake classifier maps it too, DER finding wins dedup as with expiry.
- TLS-02 (middle ground): IP targets were never hostname-checked.
  Now a certificate carrying IP SANs for other addresses is a mismatch
  finding; DNS-only certificates scanned by IP stay suppressed (that
  noise was the original design decision, README updated).
- WEB-01: `_url_host` bracketed IPv6 but did not percent-encode zone
  ids, and `scan_host` built its URL unbracketed. Both sites now share
  the winrm_endpoint pattern (RFC 6874 zone encoding).
- WEB-02: header checks tested presence only, so `HSTS max-age=0`
  passed. Values are now validated (HSTS max-age, XFO DENY/SAMEORIGIN,
  XCTO nosniff, conservative CSP weakness: bare `*`/`unsafe-inline`/
  `unsafe-eval` in script-src/default-src, Referrer-Policy tokens);
  ineffective values are `invalid_header` findings carrying the observed
  value. Referrer-Policy was not checked at all; added at Low.
- WEB-03: CSP and XFO were evaluated independently. Non-wildcard
  `frame-ancestors` now suppresses missing-XFO (`frame-ancestors *`
  does not); missing CSP severity High -> Medium (hardening, not proof
  of an exploitable flaw).
- TLS-04: `_is_tls_port` probed with the default context (TLS >= 1.2
  floor), so TLS-1.0-only services on nonstandard ports were treated as
  plain HTTP and certificate checks were skipped. The probe now uses
  min TLSv1 + `ALL:@SECLEVEL=0`, like tls_scanner's pinned probes.
- INV-01: `classify_handshake_error` mapped reset/EOF to "rejected",
  contradicting its own docstring; a rate-limiting appliance could
  manufacture a false `no_modern_tls`. Reset/EOF are now "unknown"
  (not_testable) — the safe direction. Existing protocol test updated.
- INV-02: certificate error classification matched message text only.
  OpenSSL `verify_code` is consulted first (9/10/18/19/20/62), text is
  the fallback for unmapped codes.
- CVE-01: online CVEs were excluded from canonical findings, so SARIF
  omitted them and `--online --fail-on critical` could exit 0 on a
  high-confidence Critical. Totals/breakdown/risk score still exclude
  online CVEs (documented design), but a separate `gate_findings` list
  (canonical + high-confidence version-range online matches) now drives
  SARIF and `--fail-on`, and is exposed additively in JSON. Low-
  confidence product-only matches never gate and stay out of SARIF.
- CVE-03: every offline range match claimed high confidence, including
  distro builds whose backported fixes are invisible in the banner.
  A distribution suffix (`-1ubuntu4.7` etc.) now yields medium
  confidence plus a possible-backport note; bare versions stay high.

## Audit Phase C — reliability & honesty (2026-12-12)

External audit findings REL-01/02, INV-03/05, RISK-01/02, WEB-04,
DOC-01/02 and the CVE-04 residual, each verified against the code
before fixing. Tests first: tests/test_audit_phase_c.py (38 tests,
all failing before the fix) plus tests/test_integration_phase_c.py
(end-to-end CLI: injected host failure + injected web failure +
malformed temp signatures + structured success-zero collection mock +
SMB exposure -> HTML/JSON/SARIF -> `--fail-on high` exit 2 ->
`partial` status, coverage counters/completeness, limitations).
Phase A/B integration tests still pass. Suite 735 -> 774.

- REL-01: `scan_targets` swallowed per-host exceptions at debug level,
  web per-port errors were log-only, and main unconditionally stored
  `completed`. New `core/coverage.py` counts host scans and web
  assessments (attempted/succeeded/failed/skipped) with affected
  targets/reasons as limitations; counters persist via migration 6
  (`scans.coverage_json`); any failure (host, web, collection,
  signature validation) yields status `partial`. Design decisions:
  discovery-dead hosts and connection-refused web ports are
  skipped/not-testable, not failures, so ordinary range scans do not
  become partial; a header-fetch timeout/other error is a failed web
  assessment (previously indistinguishable from clean). Old scans
  have no coverage record and report completeness as unknown.
- REL-02/INV-03: `collect_connections` returned a bare list, so
  success-zero, auth failure and a missing `ss` were identical, and
  the caller marked empty remote results `failed` (or silently fell
  back to psutil locally). It now returns `CollectionResult` (a list
  subclass for backward compatibility) with status success /
  success_empty / auth_failure / connection_failure /
  permission_denied / unsupported / parse_error / timeout /
  command_failure and a credential-scrubbed detail. The caller
  branches on status: success-zero stores `success_empty`, local
  psutil fallback runs only on failure. WinRM script forces arrays
  (`@(...)`, `-Depth 4`) with `$ErrorActionPreference='Stop'`, null
  connections/processes and bare-null JSON normalize to success-zero,
  single-object JSON still works, and non-zero exits are classified
  from stderr. SSH reads exit status + stderr; missing `ss` falls
  back to `netstat -tunp` (new pure parser), both missing is
  `unsupported`, garbage output is `parse_error`.
- INV-05: signature files were trusted blindly (log-only failure,
  unknown severity silently INFO via normalization, duplicates and
  missing fields uncaught). New shared `core/signatures.py` validates
  `signatures.json` (sections, required fields, severity enum,
  header type, port range/protocol, duplicates) and
  `cve_signatures.json` (required fields, severity enum, aliases,
  affected-range bounds parseable, duplicates) at load in the web
  scanner, report generator and offline CVE lookup. Invalid entries
  are dropped; every error becomes a scan limitation and a coverage
  failure record (scan `partial`), never a silent clean.
- RISK-01: port-exposure findings used `source: "port"` with no
  subtotal, and remediation text could be read as asserting SMBv1/NLA
  state. Source is now `exposure` in findings/recommendations/HTML/
  JSON/SARIF, with `exposure_findings_count` + per-severity
  `exposure_breakdown` beside the gauge and in the JSON summary;
  description states reachability only, protocol configuration not
  verified. Severities and score weights unchanged (snapshot test
  asserts no "SMBv1 is enabled"/"NLA is disabled" wording).
- RISK-02: the risk gauge implied full coverage. A completeness line
  beside it (and `summary.coverage`/`summary.completeness` in JSON,
  run properties in SARIF) states probed/alive, host and web
  succeeded/attempted with failed/skipped, skipped/not-testable
  total, completeness % and offline/online mode. Test: partial scan
  shows reduced completeness with an identical risk score.
- WEB-04: nothing stated the web checks are static/configuration
  only. `WEB_COVERAGE_NOTE` now travels in every report's Scan
  Limitations (HTML/JSON/SARIF) and is stated in README Known
  Limitations and the website limitations section: tested headers/
  TLS/Server disclosure vs untested SQL injection, XSS, authentication
  bypass, SSRF, file upload, business logic, API/DAST.
- DOC-01: SECURITY.md still claimed 2.6.x support and online-by-
  default. Rewritten against the code: 3.0.x, `--online` opt-in,
  exact endpoints (CIRCL vendor/product/per_page — version matched
  locally, not sent; KEV catalog download; EPSS CVE IDs only), 7-day
  caches (`cve_cache` table, `kev_cache.json`, `epss_cache.json`),
  data-dir resolution incl. the Windows doubled path, credential
  handling (no CLI password, env-var warning, prompt, ssh-key
  passphrase, agent disabled, scrubbing, range guards), WinRM HTTPS
  5986 and the three insecure options.
- DOC-02: TODO's stale "CI quality gates" line removed (landed in
  3.0.0); genuinely open items kept; Phase A/B/C state synced.
- CVE-04: product-only online matches inflated the Online CVEs KPI
  and wore an unqualified severity tag. KPI now counts confirmed
  version matches only; `online_product_only_count` and
  `online_cve_total_count` are separate, rows carry
  `informational: true` and a severity label stating the version was
  not confirmed, in HTML and JSON. Gate/SARIF exclusion (CVE-01)
  unchanged.

## Phase D — polish (branch `fix/audit-phase-d-polish`)

- **NET-01**: discovery probed only (22, 80, 443, 445, 3389), so an
  8080-only host in a range was skipped as dead with no CLI remedy.
  `--discovery-ports` adds probes; requested web ports are always
  unioned in (constructor + CLI); the effective set is in the scope
  record; non-answering ≠ dead is stated in report limitations.
- **NET-03**: `_iter_hosts` deduped target strings only; overlapping
  ranges rescanned addresses (and re-sent credentials). Address-level
  seen set, first occurrence wins; memory bounded by the range cap
  unless `--force` (documented).
- **NET-05**: web scan created one task per stored host. Bounded
  FIRST_COMPLETED scheduling at web concurrency; synthetic 200-host
  test asserts live tasks stay ≤ concurrency + slack.
- **PERF-02**: no preflight estimate; a /16 × 1000 ports started
  silently. Estimate printed always (range-arithmetic host count,
  capped; unresolved hostname = 1), refusal above 10M attempts
  without `--force`, before filesystem access.
- **INV-04**: IPv6 targets rendered `2001:db8::1:443` everywhere.
  `format_target` brackets literals (zone `%25`) at display sites
  only; raw fields unchanged; sort key bracket-aware.
- **PERF-01**: only safe wins — per-report banner-match cache,
  O(1) recommendation target dedup, single signature-DB read.
  Residual documented: in-memory report materialization; pagination
  deferred rather than a risky rewrite.
- Tests first (13 failing), then 12 regression + 1 integration
  (loopback range, ephemeral web port discovered via union, estimate
  printed, formats agree). 787 total.

## Final sync (branch `docs/final-sync-audit-phases`)

All `.md` files and the website were re-checked against the code:
test counts 787 everywhere (README badge/tree/development section,
website meta/hero/stats), Phase A–D entries complete in the
CHANGELOG Unreleased section (reordered C before D), TODO phase
state current, SECURITY.md already rewritten in Phase C.
`docs/sample-report.html` regenerated from a synthetic loopback
seed so it shows the completeness line, exposure subtotal and
static web-coverage note; `docs/report-screenshot.png` still shows
the previous report layout (regenerate from the new sample when
convenient). Full suite + ruff + mypy + integration A+B+C+D +
clean-venv loopback smoke re-run on this branch.

## v3.1.1 patch (branch `fix/closed-web-port-skip`)

Post-release verification installed v3.1.0 from its tag into a clean
venv and ran a loopback scan: exit 0, all formats written, but status
`partial` with web failures on closed 8080/8443. Root cause: aiohttp
wraps a refused connection in `ClientConnectorError` (OS error in
`.os_error`), so the Phase C `except ConnectionRefusedError` skip
handler was dead code against the real client — unit tests had only
exercised the bare exception. Fix: `_is_connection_refused()` checks
the bare exception, a wrapped `ConnectionRefusedError`, or
`errno.ECONNREFUSED`; refused = skipped with a limitation note, other
connector errors stay failures. Regression tests construct the real
`ClientConnectorError` shape (refused -> skipped, timeout -> failed),
failing before the fix. Version 3.1.1, counts 789.

## Audit-2 Phase E — security (branch `fix/audit2-phase-e-security`)

Tests first: `tests/test_audit_phase_e.py` (32 tests, 25 failing before
the fix) plus `tests/test_integration_phase_e.py` (1 end-to-end CLI
test). No live network in tests: scripted resolver + loopback aiohttp
server for redirects, mocked paramiko, fake collector.

- **SEC-01** (`core/web_scanner.py`): `_redirect_allowed` previously
  set `addresses = []` for same-host and authorized-hostname hops, so
  neither the exclusion check nor any pinning applied, and the shared
  aiohttp session re-resolved at connect time (DNS-rebinding window).
  Now every hop — and the initial URL — goes through
  `_validated_addresses`: resolve fresh, reject when any answer is
  excluded or invalid, return the approved set. `_fetch_headers` uses
  a per-fetch session whose `TCPConnector` carries a `PinnedResolver`
  (only the hop's validated addresses; unknown host raises, never
  system DNS), `use_dns_cache=False`, `force_close=True` so a later
  hop cannot reuse an earlier hop's connection. The URL hostname is
  untouched, preserving Host and TLS SNI/certificate hostname.
  Trade-off: a non-aiohttp `self.session` remains an explicit test
  seam used as injected; production sessions are created by
  `__aenter__` and always take the pinned path. Rejected hops keep the
  existing limitation wording. Tests: authorized hostname resolving to
  excluded private/loopback/link-local/IPv6-loopback, mixed
  allowed+excluded answer, same-host answer changing to excluded,
  validation-vs-connection answer change (resolver called once, Host
  header preserved, landing reached via the pinned address), initial
  hostname resolving excluded (never connects), pinned resolver
  fail-closed for unknown hosts.
- **SEC-02** (`core/network_scanner.py`, `main.py`, report): the
  auth-port guard only applied to multi-host scans and only when the
  auth port had been scanned; otherwise credentials were attempted.
  Now, for every host: scanned+open proceeds, scanned+closed records
  `no_service`, not-scanned records `not_scanned` (new status in DB,
  JSON `collection_status`, HTML template, report priority list, and
  a scan limitation naming the port). `auth_port_guard` is retained
  for caller compatibility but no longer disables the guard.
  `--creds-all-hosts` is enforced twice against the final set: the CLI
  resolves a credentialed hostname target up front (pinning the
  answer, exclusions applied) and refuses >1 final address without
  the flag; `NetworkScanner.scan_targets` re-checks the
  resolved/pinned expansion (capped count) before scanning anything,
  so direct API callers get the same protection. Existing tests
  updated where they asserted the old insecure behaviour:
  `test_creds_guard` unscanned-port test now expects `not_scanned`
  with no collector built; `test_rate_limit` and the Phase C
  caller-status test seed the auth port scanned+open instead of
  disabling/bypassing the guard.
- **SEC-03** (`core/remote_collector.py`, `main.py`): the key
  passphrase travelled in the `password` field and was passed to
  paramiko as `password=`, enabling password-auth fallback with the
  passphrase. Credentials now carry separate `password`/`passphrase`
  fields; key mode passes `passphrase=` and omits `password`
  entirely, password mode omits `passphrase`. `_scrub`/`_result`
  accept both secrets so logs and `detail` never contain either.
  Trade-off: a legacy caller passing the passphrase positionally as
  `password` with a key file no longer has it used as a passphrase —
  it must use the explicit field (all internal callers updated).
  Tests mock paramiko: encrypted-key passphrase, key-only (no
  password kwarg), password mode (no passphrase kwarg), wrong
  passphrase -> `auth_failure` with both secrets absent from log and
  detail, CLI key mode stores the env value as `passphrase` with
  `password=None`.
- **DB-01** (`core/database.py`): backup failure previously logged a
  warning and migrated anyway, and the backup was taken after the
  `CREATE TABLE IF NOT EXISTS` DDL had already mutated an adopted
  database. Now the stored version is read without creating anything,
  and when migrations are pending the backup runs before any DDL; any
  failure raises `RuntimeError` with the original database and schema
  version untouched. `_backup_database` writes to a `.tmp` sibling,
  verifies it (exists, non-empty, `SQLite format 3` header,
  `PRAGMA quick_check` = ok), then moves it into place; an existing
  backup is verified and never overwritten, and a corrupt existing
  backup aborts rather than being trusted or replaced. Tests: backup
  raising, read-only backup path, corrupt existing backup preserved,
  retry never overwrites a valid backup, fresh DB unaffected, created
  backup is verified SQLite containing the original rows.
- Integration (`tests/test_integration_phase_e.py`): real CLI over
  loopback with a legacy DB in the data dir — verified backup +
  migration to current schema, same-host redirect followed to the
  landing page, single-host credential collection skipped as
  `not_scanned` (auth port not in `-p`), HTML/JSON/SARIF agree,
  secret absent from all formats, `--fail-on medium` exits 2 after
  reports are written. Suite total 822 tests (789 + 33 new).

## Audit-2 Phase F — detection (branch `fix/audit2-phase-f-detection`)

Tests first: `tests/test_audit_phase_f.py` (76 tests; collection
failed before the fix on the missing CPE parser, and the integration
test failed on the old behaviour) plus
`tests/test_integration_phase_f.py` (1 end-to-end CLI test). No live
network in tests: fake sessions, generated certificates, loopback
servers only. No existing tests were weakened. Two old tests were
updated to the new correct behaviour: `test_cve_modes` stats
assertions now include the CVE-03 `records_returned` counter. The
other old-behaviour assertions (distro suffix equality, attached
pre-releases, header values, self-signed fixtures) still pass
unchanged under the new rules.

- **CVE-01** (`core/versioning.py`, `core/vuln_lookup.py`,
  `core/online_cve.py`): the old regex discarded everything after
  `-`/`+`/`~`, so `1.0.0-rc1` equalled `1.0.0`. Now the suffix is
  classified (`classify_version_suffix`): pre-release words
  (dev/snapshot/nightly < alpha < beta/milestone < pre/preview/ea <
  rc/cr, with attached or dotted numbers, `1.0.0-alpha.2` <
  `1.0.0-alpha.10`) sort before the release attached or after `-`/`~`;
  digit-led and distro-word suffixes (`-1ubuntu`, `-1.el9`, `-3.fc40`)
  and `+build` metadata are discarded as before, keeping the
  medium-confidence possible-backport labelling; `final`/`ga` equal
  the release and patch words sort after it. An unrecognized suffix
  is ambiguous: distinct from and before the final release in
  versioning, a medium-confidence match offline, and a
  low-confidence (never high) match online — final-release equality
  is never invented. Offline extraction and online banner parsing
  keep pre-release/ambiguous suffixes in the version, so
  `Apache/2.4.49-rc1` no longer matches the 2.4.49 final-release CVE.
- **CVE-02** (`core/online_cve.py`, report): `parse_cpe23` splits on
  unescaped colons only and unescapes components (`\:` `\\` `\-` in
  vendor/product/version; escaped `\*`/`\-` are literal values, not
  wildcard/NA). The previously unused `product` parameter now
  validates part/vendor/product against the CPE dictionary names for
  the queried product: a different part (`o`/`h`), vendor or product
  never matches, suppresses the product-only fallback, and its
  affected entry's `versions[]` are not evidence for the queried
  product. NA (`-`) in part/vendor/product/version never matches.
  Wildcard (`*`) in any of those is at most a low-confidence
  informational `cpe_wildcard` match — the report treats it (and any
  low-confidence online match) as informational, excluded from the
  confirmed KPI and the `--fail-on` gate. Exact identity + version
  stays high; range evidence still wins over a wildcard CPE.
- **CVE-03** (`core/online_cve.py`, both scanners): stats now record
  `records_returned` (accumulated), `cap_hit` and `cap_limit` — set
  when a response fills the 25-record per-request cap, when findings
  are truncated to `max_results`, when a cached result is truncated,
  and when the network scanner's per-host store cap truncates.
  `truncation_limitation(stats)` turns that into a "hit the
  N-record cap … results are not complete" scan limitation, recorded
  by both scanners so it reaches HTML, JSON `scan_limitations` and
  SARIF `scanLimitations` through the existing mechanism.
- **WEB-01** (`core/web_scanner.py`, report): header checks now key
  `https_only` (HSTS) and finding attribution (protocol, port, dedup)
  to the final response after approved redirects, so an http→https
  redirect evaluates HSTS on the final HTTPS response and an
  https→http downgrade does not. Findings carry `original_url`,
  `final_url`/`url`, and the description preserves both URLs, so
  every format shows them; the report findings list and SARIF
  properties now carry `protocol` instead of dropping it. When the
  final endpoint is HTTPS and the original was not, its TLS is
  assessed with `check_ssl` if the final host is in the authorized
  scope and the final port is an authorized web port (skipping the
  duplicate when that endpoint gets its own scan iteration);
  otherwise a limitation states its TLS was not tested.
- **WEB-02** (`core/web_scanner.py`): CSP is evaluated effectively.
  Duplicate directives are first-wins. Fallback chains:
  script-src-elem → script-src → default-src, script-src-attr →
  script-src → default-src, script-src → default-src for
  `'unsafe-eval'`, and the style-src-elem/-attr equivalents, so
  `script-src` overrides `default-src` for scripts and style is
  considered. A nonce/hash (or `'strict-dynamic'`) in the governing
  script/style directive makes `'unsafe-inline'` ineffective per
  spec (an explicit `-attr 'unsafe-inline'` remains a finding).
  Multiple CSP headers are separate policies enforced as an
  intersection: a weak source is a finding only when every policy
  effectively allows it — one policy blocking it blocks it in the
  browser — while a policy that does not govern a category restricts
  nothing there and does not rescue another policy's weakness; a
  category no policy governs is not itself a finding. All header
  values are read (`getall`), so duplicate CSP/Referrer-Policy
  headers are seen. `frame-ancestors` restriction likewise applies
  across policies.
- **WEB-03** (`core/web_scanner.py`): Referrer-Policy applies the
  last recognized token; `unsafe-url` (including as the last token,
  e.g. `no-referrer, unsafe-url`) is a new `weak_header` finding at
  the signature's Low severity with "valid but weak" wording, while
  `unsafe-url, no-referrer` passes and unrecognized values stay
  `invalid_header`.
- **TLS-02** (`core/tls_scanner.py`, `config/signatures.json`):
  `cryptography` is a declared runtime dependency, so the
  verification route was taken (no new dependency, no rename).
  `analyze_certificate` reports `self_issued` (issuer == subject),
  `signature_verified` (True/False/None) and `self_signed` only when
  both hold, verifying RSA (PKCS#1 v1.5 and PSS), EC, DSA and
  Ed25519/Ed448 signatures with the certificate's own key. A
  self-issued certificate signed by a different key produces no
  self-signed finding; the signature description now states the
  verification. OpenSSL verify-code classification (18/19) is
  unchanged, as that is OpenSSL's own verdict.
- Integration (`tests/test_integration_phase_f.py`): real CLI over
  loopback — HTTP redirects to an HTTPS service with no HSTS, an
  effective-safe CSP (weak `default-src` overridden by script/style),
  `Referrer-Policy: no-referrer, unsafe-url`, a verified self-signed
  certificate and an `Apache/2.4.49-rc1` banner. HTML/JSON/SARIF
  agree: exactly one HSTS finding attributed to the final
  https endpoint with original + final URL, no CSP finding, weak
  Referrer-Policy and self-signed findings present, no
  CVE-2021-41773, redirect limitation in every format, and
  `--fail-on medium` exits 2 after reports are written. Suite total
  899 tests (822 + 77 new).

## Audit-2 Phase G — reliability (branch `fix/audit2-phase-g-reliability`)

Tests first: `tests/test_audit_phase_g.py` (30 tests) plus
`tests/test_integration_phase_g.py` (1 end-to-end CLI test). No live
network in tests: fake resolvers/sessions, monkeypatched chmod/replace,
loopback servers only. Old-behaviour tests updated, none weakened:
Phase D estimate math (PERF-01 classes), scope-record exact key set
(SCOPE-01 fields), schema version 6 → 7 (ENRICH-01 column), the
three CLI pre-resolution fakes are now async (NET-01 bounded
helper), lookup fakes accept the new `rate_limiter` keyword, the
cache-hit stats assertion includes `source_status`, and the online
note wording follows the Risk Index rename. Full suite: 930 passed
(899 + 31 new), run in chunks in this environment.

- **Cancellation** (`main.py`, both scanners): Ctrl-C previously
  exited 0 and a `CancelledError` inside `run_scan` fell into the
  generic handler and was recorded `failed`. Now
  `KeyboardInterrupt`/`CancelledError` persist coverage and
  limitations as far as known (shielded writes), the pinned resolved
  addresses and per-source enrichment status, then status
  `cancelled`; no report is generated (the safer choice — a report
  labelled cancelled could still be read as results; the DB record
  and limitation state the cancellation), the message says so, and
  the process exits 130. Swallow points that caught
  `CancelledError` as a generic `Exception` (reverse DNS, discovery
  and port probes, banner grab, credentialed collection, host store,
  web TLS probe and per-port web assessment, enrichment) now
  re-raise it. Interruption during report generation also marks the
  scan cancelled; atomic writes (below) mean no truncated file, and
  any format completed before the interrupt belongs to a scan whose
  record says cancelled.
- **NET-01** (`utils/net_utils.py`, both scanners, `main.py`): every
  forward lookup is bounded by `--dns-timeout` (new flag, default
  2.0s, the existing scanner `dns_timeout` setting shared with
  reverse DNS) via `asyncio.wait_for` around
  `resolve_forward_addresses` — hostname pinning
  (`NetworkScanner._resolve_once`), web scope checks
  (`WebScanner._resolve_for_scope`, new `dns_timeout` parameter) and
  CLI pre-resolution (now `resolve_hostname_addresses_async`, run
  non-blocking instead of a blocking `getaddrinfo`). The default
  path runs `getaddrinfo` in a daemon thread so a hung resolver
  cannot delay exit. `dns_failure_reason` distinguishes timeout /
  NXDOMAIN (name does not exist) / no address records / resolver
  failure in scanner limitations, redirect rejection reasons and
  CLI errors; an empty answer is "no address records", never a
  generic failure.
- **DATA-01** (`utils/fs_permissions.py`, `main.py`,
  `core/database.py`, `utils/logger.py`, `core/enrichment.py`,
  `core/report_generator.py`): `mkdir(mode=0o700)` did nothing for a
  pre-existing data directory. Existing directories are now
  validated and tightened to `0700` on POSIX, best-effort with a
  warning naming the path and modes when chmod fails or does not
  take; the database file, migration backups, log file, enrichment
  caches and reports are tightened/written `0600`. Windows is a
  graceful no-op (NTFS ACLs govern). The operator-chosen report
  directory itself is not chmodded — only the files written into it.
- **SCOPE-01** (`utils/scope.py`, `main.py`, report): the scope
  record gains additive `ports` (the full network port list;
  `ports_count` kept), `force` and `dns_timeout`.
  `resolved_addresses` is always recorded for hostname targets:
  after the network scan the CLI merges the scanner's pinned
  addresses into the stored scope (`DatabaseManager.update_scan_scope`),
  including on the cancellation path, so it no longer depends on
  CLI pre-resolution having run. The HTML scope table shows the
  port list, force flag, pinned addresses and DNS timeout.
- **Atomic report writes** (`utils/fs_permissions.atomic_write_text`):
  HTML/JSON/SARIF content is built in memory, written to a
  temporary file in the same directory, fsynced, chmodded `0600`
  and `os.replace`d into place; enrichment caches use the same
  helper. A simulated replace failure leaves the previous complete
  file (or no file) and no temporary leftovers — tested at the
  helper and through `generate_reports`.
- **ENRICH-01** (`utils/single_flight.py`, `core/online_cve.py`,
  `core/enrichment.py`, `core/database.py` migration 7, report):
  concurrent cache misses collapse into one external request —
  CIRCL keyed by (database, banner key), KEV by cache directory,
  EPSS by (cache directory, CVE set) — with waiters shielded from
  each other's cancellation and each receiving its own findings
  copy. Per-source status (`circl`/`kev`/`epss`:
  ok/unavailable/disabled, worst outcome wins on merge) is recorded
  by both scanners (and on cancellation), stored in
  `scans.enrichment_status_json`, and shown in the HTML online
  section, JSON `enrichment_status` (scan + summary), SARIF run
  properties, and as a limitation whenever a source is unavailable.
  Offline scans record all three `disabled`; pre-migration scans
  report disabled when offline and unknown when online, never an
  invented ok. Cache hits record ok (the sources produced the data
  when fetched) and make no request.
- **RISK-01** (`core/report_generator.py`, template, `README.md`,
  `core/coverage.py`): the gauge is renamed **Risk Index
  (heuristic)**; the formula `min(100, int(1.5 × Σ weights))` with
  weights CRITICAL 15 / HIGH 8 / MEDIUM 4 / LOW 1 / INFO 0.5 and the
  grade bands are published in the README and under the gauge, and
  the completeness line uses the same name. JSON keeps `risk_score`
  and adds the additive `risk_index` alias plus `risk_index_note`;
  SARIF gains only the enrichment-status property. Values are
  unchanged.
- **PERF-01** (`main.py`, `core/online_cve.py`,
  `core/enrichment.py`): `estimate_workload` no longer claims an
  upper bound. It counts port, discovery, web, redirect-hop (5 per
  fetch), TLS fan-out (approx. 11 handshakes per web port:
  certificate + 4 protocol + 6 cipher-group probes), credentialed
  (1/host) and enrichment (approx. 1 CIRCL lookup per host + 1 per
  web port + KEV + EPSS) attempts, and the CLI prints the breakdown
  labelled "approximate, not an upper bound". The 10,000,000
  `--force` gate keeps its threshold but trips earlier for
  web/TLS-heavy scans than the old hosts × ports math — noted in
  the changelog and README. `--rate` now covers enrichment: every
  actual CIRCL/KEV/EPSS request acquires the shared limiter (cache
  hits and single-flight waiters acquire nothing); credentialed
  collection already acquired it. DNS lookups remain unthrottled
  and the README/help say so.
- Integration (`tests/test_integration_phase_g.py`): real CLI over
  loopback against `localhost` (no pre-resolution trigger) with
  `--force --format all --fail-on low` exits 2; scope carries the
  full ports, force, DNS timeout and pinned loopback addresses;
  reports are complete, `0600`, with no temp leftovers; Risk Index
  alias/note and disabled enrichment status agree across formats.

## Audit-2 Phase H — packaging (branch `fix/audit2-phase-h-packaging`)

Tests first: `tests/test_audit_phase_h.py` (16 tests) plus
`tests/test_integration_phase_h.py` (1 end-to-end CLI test). No live
network in tests: platformdirs is mocked with a Windows-style
appauthor-aware fake, scanners/DB are fakes, loopback server only.
Old-behaviour tests updated, none weakened: six `platformdirs`
monkeypatches now accept the `appauthor` keyword
(`lambda name, **kwargs:`). Full suite: 947 tests (930 + 17 new).

- **CI matrix + packaging job** (`.github/workflows/ci.yml`): Ubuntu
  gains Python 3.12 (matrix now Ubuntu 3.11/3.12/3.13, Windows 3.13,
  macOS 3.13), so the README's Python claim is backed exactly; the
  README Verification section states the matrix verbatim. New
  `packaging` job (Ubuntu, 3.13): `pip install build` in the job only
  (not a runtime/dev dependency), `python -m build`, a contents check
  (wheel carries `main.py`, both signature JSONs and the report
  templates; sdist carries `main.py` + signatures), then the wheel is
  installed into a clean venv under `mktemp -d` — outside the repo —
  and the installed `secappliance` runs `--version`, `--help` and a
  loopback scan (`127.0.0.1 -p 9 -w 9 --format all`, temp
  `SECAPPLIANCE_DATA_DIR`) from a temp cwd with HTML/JSON/SARIF
  asserted. YAML validated by parsing; the whole job was also
  simulated locally in `/tmp` (build 1.6.1, Python 3.12): wheel +
  sdist built, contents OK, clean-venv install, `--version` printed
  `SecAppliance 3.1.1`, loopback scan exit 0 with all three reports.
  No dist artifacts committed.
- **DOC-01** (`main.py`): `platformdirs.user_data_dir("SecAppliance",
  appauthor=False)` — single `%LOCALAPPDATA%\SecAppliance` on Windows,
  a no-op on Linux/macOS where appauthor is ignored (legacy path then
  equals the new one and nothing migrates). `_migrate_legacy_data_dir`
  copies (merge, never overwrite, snapshot walk because the legacy
  dir sits inside the new one) when only the legacy doubled directory
  holds data, logs the migration, and never deletes the old
  directory; both-hold-data prefers the new directory and warns the
  legacy one is left in place; a failed copy falls back to the legacy
  directory (retried next run) so the database stays reachable. The
  chosen directory is cached per process keyed by the (new, legacy)
  pair so log-path and DB-path calls always agree. The
  `SECAPPLIANCE_DATA_DIR` override is untouched: platformdirs is not
  consulted, no migration runs, unusable values still fail closed.
  README (data-directory + platform-limitations sections), SECURITY.md
  and the `get_app_data_dir` docstring now agree on the single path;
  the doubled-directory item is removed from `docs/TODO.md`.
- **API-01** (`main.py`, README "Exit Codes"): 0 success, 1 runtime or
  SecAppliance validation error, 2 `--fail-on` gate met or CLI usage
  (argument-parser) error — collision documented explicitly and kept
  for compatibility — 130 cancelled. Runtime failures previously
  propagated as an unhandled traceback; `asyncio.run(run_scan())` is
  now wrapped so any failure (including DB connect, which sat outside
  the inner try, and output-directory creation) prints one clean
  `Error: …` line and exits 1, with the traceback logged only under
  `--verbose`. Each documented code is pinned by a test (success,
  runtime with/without `--verbose`, gate, three parser usage errors,
  cancellation; Phase G's cancelled-status tests also stand).
- Integration (`tests/test_integration_phase_h.py`): real CLI over
  loopback with a mocked Windows-style platform dir — legacy marker
  file migrated into the single directory, old directory untouched,
  DB/log created in the single directory, HTML/JSON/SARIF written,
  `--fail-on low` exits 2.

## Audit-3 Phase I — TLS pinning + final-endpoint assessment (branch `fix/audit3-phase-i-tls-pin`)

Tests first: `tests/test_audit_phase_i.py` (13 tests) plus
`tests/test_integration_phase_i.py` (1 end-to-end CLI test). 11 of the
13 failed before the fix for the right reasons (TLS probes connecting
to the hostname / system DNS, no final-endpoint assessment); the 2
that passed are characterization guards (own-iteration dedup,
https -> http downgrade). No live network: loopback servers on port 0,
scripted resolvers, certificates generated in the pytest workdir.
Audit-3 IDs SEC-04/WEB-04 are unrelated to the earlier SEC-04/WEB-04
notes above. One old-behaviour test updated, none weakened:
`test_hostname_mismatch_with_patched_connect` now routes its
unresolvable name through the scanner's resolver seam (the validated
pin) instead of patching `asyncio.open_connection`; assertions
unchanged.

- **SEC-04 (P1)** (`core/web_scanner.py`, `core/tls_scanner.py`):
  problem — HTTP/redirect fetches were pinned to scope-validated
  addresses (SEC-01), but every TLS connection (`check_ssl`
  certificate inspection and verified handshake, protocol/cipher
  probes via `tls_scanner._default_connect`, and the
  `_is_tls_port` probe) connected to the hostname, so system DNS
  answered again at connect time and a changed answer could take
  the scanner to an excluded/unvalidated address (TOCTOU), also
  losing SNI on the certificate/verified connections. Fix — the
  validated address set is preserved per endpoint
  (`_validated_endpoints`, keyed by host+port) from HTTP/redirect
  validation for the initial target and the final redirect endpoint,
  and all TLS probes connect through `tls_scanner.pinned_connect`
  to those addresses (tried in order) with the hostname preserved as
  `server_hostname` for SNI + certificate verification; IP-literal
  targets connect to that IP (named as server_hostname only for the
  verified handshake, so an IP SAN can match, no IP SNI otherwise).
  A TLS probe with no preserved set validates once through the same
  exclusion-checked resolution as the header fetch and preserves the
  result; if that fails (excluded/unresolvable) it fails closed —
  a not-tested limitation, no connection, never a system-DNS
  fallback. `tls_scanner` probe functions take an explicit
  `addresses=` set and fail closed for a hostname without one
  (IP literals connect to themselves); the injected `connect` test
  seam is unchanged. Pins live for one `scan_targets` run.
  Regression tests script the resolver to answer an allowed address
  during HTTP/redirect validation and an excluded address later,
  then assert every recorded TLS connection went to the validated
  address with the hostname as SNI and the resolver was not
  consulted again; fail-closed cases assert zero connection attempts.
- **WEB-04 (P2)** (`core/web_scanner.py` `scan_host`): problem — the
  `is_https` branch assessed only the original endpoint, so an
  https -> https redirect's final TLS endpoint (expired cert, weak
  protocol/ciphers) was never assessed, unlike the WEB-01
  http -> https branch. Fix — TLS assessment follows the final URL
  regardless of the original scheme. Decision: both endpoints are
  assessed when the original speaks TLS (it is an authorized
  endpoint in its own right); a differing final endpoint inside the
  authorized scope/web ports is assessed additionally, findings
  attributed to the final host/port with the original URL preserved
  as context in the description and in `url`/`final_url`/
  `original_url` fields, mirroring header findings. Scope now also
  accepts a final hostname whose preserved validated addresses all
  lie in the authorized networks (the test the redirect decision
  already applied). The own-iteration rule is mirrored (same host on
  another candidate port is assessed in its own iteration, not
  probed twice; findings dedupe per endpoint regardless), and a
  final endpoint outside the scope/web ports records the same
  not-tested limitation as WEB-01. A stale final URL from an earlier
  iteration is dropped before each header check. Verified with a
  real https A -> https B loopback pair (B expired: finding
  attributed to B with A as context, A still assessed once) plus
  fake-fetch cases for other-host, out-of-ports limitation,
  own-iteration and downgrade behaviour.
- Integration (`tests/test_integration_phase_i.py`): real CLI over
  loopback, HTTPS origin redirecting https -> https to a second
  HTTPS port with an expired certificate; both ports are web ports,
  so the final endpoint's expired finding appears exactly once,
  attributed to the final port, in HTML/JSON/SARIF, and
  `--fail-on low` exits 2.
- Verification: full suite 961 passed (947 + 14 new; the known local
  setgid mode-0700 case passed locally this run), ruff clean, bare
  mypy clean, real CLI loopback smoke (`127.0.0.1 -p 9 -w 9
  --format all`, temp data dir) exit 0, status `completed`,
  HTML/JSON/SARIF written.

## Audit-3 Phase K — report streaming (branch `fix/audit3-phase-k-report-streaming`)

Tests first: `tests/test_audit_phase_k.py` (8 tests) plus
`tests/test_integration_phase_k.py` (1 end-to-end CLI test). The new
tests failed before the fix (no streaming API/gate counts/atomic
stream writer). No live network: synthetic databases in the pytest
workdir, loopback server only. Two old-behaviour tests updated, none
weakened: Phase B CVE-01 gate assertions and the Phase H
`--fail-on` fake now use per-severity gate counts, asserting the same
gate outcome. (Audit-3 PERF-02 is the report-materialization
residual deferred since PERF-01; unrelated to the earlier workload
preflight PERF-02 note above.)

- **PERF-02** (`core/report_generator.py`, `core/database.py`,
  `utils/fs_permissions.py`, `main.py`): problem — report generation
  `fetchall()`-materialized hosts/vulnerabilities/connections/ports/
  online CVEs, built duplicate in-memory collections (flat + grouped
  vulnerabilities, findings + gate copy, JSON/SARIF structures) and
  whole-report strings, so peak memory scaled with inventory size
  (measured ~932 MB of traced allocations for a synthetic
  5,000-host / 50,000-finding scan). Fix — for a file-backed
  database, `generate_reports` commits the async connection, then
  streams in a worker thread (`asyncio.to_thread`, cancellation sets
  an event the worker checks between pages/chunks) over a second
  read-only SQLite connection (precedent: migration-backup
  verification). Retrieval is paginated (`fetchmany`,
  `REPORT_PAGE_SIZE = 500`; the legacy getters and the
  `DatabaseManager` bulk getters paginate too, and no report query
  uses `fetchall`). One aggregate pass streams findings once for
  totals, severity/exposure breakdowns, Risk Index inputs,
  recommendation grouping, SARIF rules and gate counts; each format
  then re-streams its rows from the database (the database is the
  spool, so formats cannot disagree): JSON/SARIF via an incremental
  encoder byte-identical to `json.dumps(..., indent=2)`, HTML via
  Jinja `generate()` over lazy paginated iterables whose
  bool/length come from the aggregate pass (grouped technical
  findings stream per host in legacy first-appearance order).
  Output is written with the new `atomic_write_stream` (chunked
  temp file, fsync, `0600`, `os.replace`; a mid-stream failure or
  cancellation removes the temp file and keeps any previous report).
  `generate_reports` returns `findings_count` + per-severity
  `gate_counts` instead of findings lists; `main.py` drives
  `--fail-on` from `gate_count_at_or_above`. Formats are validated
  before any file is written (previously an unknown format after a
  valid one left the earlier report behind). The materializing
  `_prepare_template_data`/`build_json_report`/`build_sarif_report`
  path remains for in-memory/fake databases and as the equivalence
  reference; both paths share every per-finding builder and scalar
  computation. Ordering is preserved exactly, with primary-key
  tiebreakers where the legacy `ORDER BY` left ties unspecified
  (hosts, vulnerabilities, ports, online CVEs, derived ports,
  connections); exposure dedup/order is reproduced in SQL
  (`GROUP BY ip, port ORDER BY port, MIN(id)`), and the JSON host
  inventory still nests ports by IP (duplicate-IP rows included),
  one page of hosts at a time. Online/derived/connection retrieval
  failures keep the legacy never-fails-the-report contract, with
  partial-pass counts/rules rolled back rather than half-reported.
- Equivalence: regression tests byte-compare streamed HTML/JSON/
  SARIF against the materializing builders/template on a rich
  fixture (every section: exposure/CVE/web/online-gate/product-only,
  duplicate-IP host, connections, derived ports, partial status,
  unavailable enrichment) and an empty scan, modulo the generation
  timestamp; a one-off pre/post-change comparison on the same
  fixture database produced identical SHA-256 hashes for all three
  formats. Query instrumentation (recording connection, page size
  forced to 2) asserts no `fetchall` and bounded `fetchmany` pages
  with byte-identical output.
- Large inventory: synthetic 5,000 hosts / 50,000 findings, all
  formats (~200 MB output: HTML ~129 MB, JSON ~26 MB, SARIF
  ~47 MB) generated in a subprocess in ~7 s with ~62 MB peak process
  RSS (asserted < 256 MB); a tracemalloc run of the same fixture
  peaked at ~9 MB of traced allocations versus ~932 MB on the
  materializing path. Residual, documented in `docs/TODO.md`:
  recommendation grouping state (distinct targets per title) and
  SARIF rules scale with distinct finding titles/targets, the host
  inventory holds one page of hosts (plus that page's ports), and
  the materializing path remains for non-file databases.
- Integration (`tests/test_integration_phase_k.py`): real CLI over
  loopback HTTP, `--format all --fail-on low` exits 2 via gate
  counts; reports complete, `0600`, no temp leftovers, totals/Risk
  Index/enrichment status agree across formats.
- Verification: full suite 970 passed (961 + 9 new), ruff clean,
  bare mypy clean, `py_compile` clean, real CLI loopback smoke
  (`127.0.0.1 -p 9 -w 9 --format all`, temp data dir) exit 0,
  status `completed`, HTML/JSON/SARIF written `0600`. A mutation
  check (streamed-JSON separator broken in a scratch copy) failed
  the byte-equivalence test as required, then was reverted.

## Audit-3 Phase L — sample report + screenshot regen (branch `chore/audit3-phase-l-sample-regen`)

Tests first: `tests/test_integration_phase_l.py` (2 tests). The
committed-sample guard failed before the regeneration (the sample
still showed the pre-rename "Risk Score: 25/100" and no Risk Index
wording); the pipeline test exercises the same generation path the
sample came from. No live network: loopback fixture services only.

- Problem: `docs/sample-report.html` and
  `docs/report-screenshot.png` predated the Risk Index rename
  (Phase G) and later report wording/scope rows, so the public
  sample did not match the current report. The old screenshot also
  showed a different operator than the sample HTML.
- Fix: regenerated both from a real loopback fixture scan with the
  current code — expired self-signed TLS service (18443), plain
  HTTP service (18080) and SSH banner `SSH-2.0-OpenSSH_7.2p2`
  (10022) on 127.0.0.1, `--offline --format all`, operator
  `sample`, temporary data directory. Every finding (expired +
  self-signed certificate, missing security headers, Server
  disclosure, CVE-2016-6210 from the offline signatures) is
  produced by the scanner against those local services; no
  external or fabricated data is presented. The sample shows
  "Risk Index (heuristic): 63/100", 14 findings, scan limitations
  and the offline-mode note, and contains no hostname, username or
  local paths (asserted before writing). The screenshot
  (1280×1500) was rendered headlessly from the regenerated sample
  HTML with WebKitGTK under Xvfb (the VM's Chromium build requires
  Hatch WebGL policy and cannot run standalone); the website image
  height was updated to match. README/website captions now describe
  the fixture accurately.
- Docs sync: `docs/TODO.md` records Audit-3 Phases I/K/L as done
  and drops the sample/screenshot regeneration item; the PERF-02
  residual stays (recommendation grouping/SARIF rules scale with
  distinct finding titles/targets, materializing builder path for
  in-memory/fake databases), as do the other deferred items (UDP,
  OS fingerprinting, offline DB expansion beyond 7 signatures,
  service probes, PyPI, DAST — the last now stated explicitly).
  CHANGELOG Unreleased gained the Phase L entry.
- Integration (`tests/test_integration_phase_l.py`): real CLI over
  loopback HTTP + SSH-banner fixture services, `--format all
  --fail-on low` exits 2; HTML/JSON/SARIF agree on totals/Risk
  Index/gate set, CVE-2016-6210 present, current wording asserted;
  plus the committed-sample guard (Risk Index wording, no
  "Risk Score:", loopback target, sample operator, no local paths,
  screenshot is a real PNG).
- Verification: full suite 972 passed (970 + 2 new), ruff clean,
  bare mypy clean, real CLI loopback smoke (`127.0.0.1 -p 9 -w 9
  --offline --format all`, temp data dir) generated
  HTML/JSON/SARIF `0600` with Risk Index wording.

## v3.3.0 release prep (branch `release/v3.3.0`)

Version 3.3.0 in `main.__version__` only (single-sourced; packaging
reads it dynamically). CHANGELOG Unreleased entries (Phases I, K, L)
moved under `[3.3.0] - 2026-12-13`; README/website version and test
count synced everywhere they appear (972); SECURITY.md supported
versions now 3.3.x (doc-assertion test updated to match, not
weakened); `docs/release-notes-v3.3.0.md` added, modelled on the
v3.2.0 notes — SEC-04 TLS pinning, WEB-04 final-endpoint TLS,
PERF-02 streaming with the measured memory numbers (5,000 hosts /
50,000 findings, ~62 MB peak process RSS vs ~932 MB traced
allocations materializing), sample regeneration, compatibility
(`generate_reports` internal return-shape change, no report schema
change — byte-identical output), honest limitations (grouping
state, 7 offline signatures, static-only web coverage/DAST, no
PyPI). Verification: full suite 972 passed, ruff clean, bare mypy
clean, `--version` prints `SecAppliance 3.3.0`, real CLI loopback
smoke (`127.0.0.1 -p 9 -w 9 --offline --format all`, temp data
dir) generated HTML/JSON/SARIF.

## Audit-4 FIND-01 — redirect endpoint target attribution

Problem: `WebScanner.scan_host()` stored all findings (header + TLS,
original + final redirect endpoint) via
`add_vulnerabilities_batch(host_id, ...)` under the original host
row, and the row dicts dropped the endpoint identity the findings
already carried (`host`, `port`, `url`, `original_url`, `final_url`).
Report queries joined `vulnerabilities -> hosts` for the IP, so a
final endpoint's findings inherited the original host's IP address
in HTML grouping/labels, JSON `findings[].ip`, SARIF location and
properties, and recommendation targets — correct port/description,
wrong target IP.

Fix: findings carry explicit `target_host` at creation (header:
final host; TLS: assessed host). `scan_host()` resolves each
finding's endpoint identity: `target_ip` is the endpoint's first
scope-validated address (the set connections were pinned to;
IP-literal targets are their own address; no validated set recorded
leaves NULL), plus `target_url`/`original_url`/`final_url`.
Schema migration 8 adds nullable `target_host`, `target_ip`,
`target_url`, `original_url`, `final_url` to `vulnerabilities`
(additive; fresh CREATE TABLE includes them; pre-migration backup
rules unchanged). Legacy rows keep NULL and every report query uses
`COALESCE(v.target_ip, h.ip_address)`, so old databases report
exactly as before. Streaming and materializing report paths share
the effective-IP ordering/grouping; JSON/SARIF gain the identity
fields additively (absent for legacy findings, byte-identical
legacy output); HTML shows the effective `ip:port (target_host)`.
Scope/DNS/pinning/authorization, offline default, credential
handling, cancellation and bounded-memory streaming are untouched.
Known limit: with several validated addresses, `target_ip` records
the first validated address, not necessarily the one that answered.

Verification: `tests/test_audit4_find01.py` (https original
127.0.0.1 redirects to https final ::1, expired cert on final,
self-signed on original: DB rows, JSON, SARIF and HTML all assert
the actual target IP/host/port and original/final URLs; header
findings attributed to the final endpoint; no duplicates; legacy
v7 database migrates to v8 preserving its finding, reported under
the host IP in all formats) and
`tests/test_integration_audit4.py` (real CLI loopback redirect
pipeline, `--format all --fail-on low` exit 2, stored identity +
schema v8 asserted). Full suite, ruff, mypy, coverage and smoke
results recorded in the PR.

## Audit-5 FIND-02 — actual connected peer IP attribution

Problem: FIND-01 stored `target_ip = validated[0]`, the first
scope-validated DNS answer. With several validated addresses the
first may refuse/time out while another answers, so findings could
be attributed to an address that never served them.

Fix: the actual peer is captured per connection and threaded to
each finding. HTTP: a `_PeerCapturingConnector` records
`transport.get_extra_info("peername")` for the connection handed to
each request (aiohttp releases `response.connection` after a small
body reaches EOF, so capturing at connect time is the reliable
point; `force_close` prevents pooled reuse ambiguity). TLS:
certificate-inspection findings use the writer peername;
verified-handshake failures carry the specific attempted address
that presented the rejected certificate (`pinned_connect` tags the
error); protocol/cipher probe results carry their own `peer_ip`
(accepted writer peername, rejected attempt address). Dedup keys
include the peer, so different peers keep separate findings and
same-peer repeats still dedupe. `scan_host()` stores
`finding["target_ip"]` verbatim — no `validated[0]`, no IP-literal
substitution; unknown peer is NULL. Reports: effective IP is the
stored peer whenever identity is stored (unknown stays unknown:
HTML `unknown:port (host)`, JSON `ip`/`target_ip` null, SARIF
`ip`/`targetIp` null); legacy rows without stored identity keep
the host-IP fallback, byte-identical. No migration needed —
migration-8 columns are semantically correct and reused; no
historical backfill. Scope/exclusions, per-hop DNS validation,
pinning, SNI/cert hostname, timeouts/rate limiting, cancellation,
credentials and offline default are untouched.

Verification: `tests/test_audit5_find02.py` (IPv4 first-refuses
HTTP + TLS, IPv6 peer + pinned fallback, timeout fallback,
probe peer plumbing, redirect to multi-address hostname with
DB/HTML/JSON/SARIF assertions and dedup, different peers separate
findings, unknown peer explicit in all formats, single-address
unchanged, legacy v7 migration) and
`tests/test_integration_audit5.py` (real CLI loopback pipeline,
`--format all --fail-on low` exit 2, stored peer asserted).
Full suite, ruff, mypy, coverage, packaging and smoke results
recorded in the PR. Known limit: a finding whose producing
connection's peername is unavailable (injected test sessions,
transport without peername) records unknown rather than guessing.

## v3.3.1 release prep (branch `release/v3.3.1`)

Patch release for audit-4 FIND-01 + audit-5 FIND-02 (both merged
to main before this prep). Version 3.3.1 in `main.__version__`
only (single-sourced); CHANGELOG Unreleased FIND-01/FIND-02
entries moved under `[3.3.1] - 2026-12-13`; README/website
version and test count synced (985, grep-verified no stale
972/975 as current); SECURITY.md already covers 3.3.x;
`docs/release-notes-v3.3.1.md` added, modelled on the v3.3.0
notes. Verification: full suite 985 passed, ruff clean, bare
mypy clean, `--version` prints `SecAppliance 3.3.1`, real CLI
loopback smoke (`-t 127.0.0.1 -p 22,80,443 --format all`) exit
0 with HTML/JSON/SARIF generated, schema v8.

## v3.3.2 release prep (branch `release/v3.3.2`)

Patch release for audit-7 FIND-03..FIND-07 (merged to main as
PR #39 before this prep; macOS 127.0.0.2 skip in
tests/test_audit7_find06_07.py already on main). Version 3.3.2 in
`main.__version__` only (single-sourced); CHANGELOG Unreleased
FIND-03..07 entries moved under `[3.3.2] - 2026-12-13`;
README/website version and test count synced (1007,
grep-verified no stale 985 as current; README/website edits are
version/count strings only on top of the shipped PR #37/#38
layout/demo); SECURITY.md already covers 3.3.x;
`docs/release-notes-v3.3.2.md` added, modelled on the v3.3.1
notes. Coverage gate ratcheted 84% -> 89% (measured 90.09%; a
90% floor leaves under 0.1pt margin for platform skips).
Verification: full suite, ruff, bare mypy, `--version`, and real
CLI loopback smoke results recorded in the PR.

## Audit-8 NEW-02/NEW-03 + v3.3.3 release prep (branch `fix/audit8-new02-03-v3.3.3`)

NEW-02: `normalize_network()` unwrapped only IPv4-mapped
networks, so `is_internal_target()`/`count_hosts()` classified
6to4 targets/exclusions inconsistently with the address-level
unwrapping from FIND-05. 6to4 networks (prefix >= /16) now
normalize to the embedded IPv4 network; `count_hosts()` keeps
expanding a 6to4 target in IPv6 space (no workload undercount)
and translates IPv4 exclusions into the 6to4/mapped intervals
mirroring `is_excluded()`. Teredo still not unwrapped.
NEW-03: `_check_ssl_pinned` set `inspected=True` on DER bytes
before parsing; a parser `ValueError` then lost the not-tested
limitation, and the connect-failure limitation overstated
protocol/cipher as not assessed. `_inspect_certificate()` now
returns success/failure, inspected only on successful
analysis, with separate precise limitations for unparseable
vs unreachable certificates; protocol/cipher probes report
their own limitations. NEW-01 (v3.3.2 release-body correction,
owner spelling `KyrilosKamal`) noted in CHANGELOG/notes.
Release prep in the same branch: version 3.3.3 single-sourced,
CHANGELOG `[3.3.3] - 2026-12-13`, README/website version/count
synced (1022; edits are version/count strings only on top of
the shipped layout/demo), `docs/release-notes-v3.3.3.md` added.
Tests: `tests/test_audit8_new02_03.py` (15: normalize/internal/
count/filter 6to4, unparseable-cert not-tested with protocol
finding intact, inspect success flag, precise connect-failure
limitation, CLI integration all-formats). Verification: full
suite 1022 passed, coverage 90.27% (gate 89%), ruff/mypy,
`--version`, loopback smoke recorded in the PR.

## Audit-9 NEW-04/NEW-05 + v3.3.4 release prep (branch `fix/audit9-new04-05-v3.3.4`)

NEW-04: `count_hosts()` normalized mapped targets to IPv4, so
`::ffff:192.0.2.0/120` counted 254 while the scanner's IPv6
`hosts()` yields 255 (`/126`: 2 vs 3); `--max-hosts` could admit
one host over the cap. Mapped targets now preserve the original
IPv6 host interval like 6to4 (NEW-02), IPv4 exclusions translated
into the mapped interval. NEW-05: missing peer certificate / TLS
unavailable / non-`ValueError` analyser exception were reported
as could-not-connect. `_check_ssl_pinned` now tracks an explicit
state (`connection_failed` / `certificate_missing` /
`certificate_unparseable` / `certificate_analysis_failed` /
`certificate_inspected`), `_inspect_certificate()` returns the
state, each non-inspected state records its precise limitation.
Release prep in the same branch: version 3.3.4 single-sourced,
CHANGELOG `[3.3.4] - 2026-12-13`, README/website version/count
synced (1037; version/count strings only on the shipped layout),
`docs/release-notes-v3.3.4.md` added.
Tests: `tests/test_audit9_new04_05.py` (15: mapped /120 /126
/127 /128 vs `hosts()`, translated exclusions, exact
`--max-hosts` boundary unit + CLI, missing-cert x3,
analysis-exception, unparseable/connect distinct, inspected
clean, explicit states, CLI integration all-formats); audit-8
inspect assertion updated to the explicit state. Verification:
full suite, coverage, ruff/mypy, `--version`, loopback smoke
recorded in the PR.

## Multi-model audit Phase A+B + v3.3.5 (branch `fix/multi-audit-phase-ab-v3.3.5`)

Scope = synthesis rows 1,3,26,35,13,27,46 (A) and 4,9,11,12,10,16,2
(B) only; C/D and the NOT-do list untouched. Decisions: row 10
limitation+finding (not refuse-downgrade, per synthesis); row 2
narrow special-use guard (not allowlist redesign), localhost
loopback + RFC1918 allowed, IP literal explicit; web scanner
exempts operator-authorized hostnames (network scanner guard is
the strict CLI gate, approved-set check still catches changed
answers). Row 1: NAT64 WKP + local-use + compat unwrap via a
transition-prefix table; Teredo/RFC6052 network-specific documented.
Release prep: version 3.3.5, CHANGELOG `[3.3.5] - 2026-12-14`,
README/website 1075, `docs/release-notes-v3.3.5.md`.
Tests: `tests/test_multi_audit_phase_ab.py` (38: transition
unwrap/count/internal/filter + property sweep, ReDoS cap, digit
cap, alias boundary, log sanitize, Rich escape CLI, port dedup,
EMFILE retry/record, refused-clean, fd clamp, pre-resolved
re-filter, special-use drop/mixed/localhost/private, web guard,
probe timeout/refused, trust limitation, downgrade finding,
CLI integration all-formats + `--fail-on`).
Verification: full suite + coverage, ruff/mypy/py_compile,
`--version`, loopback smoke recorded in the PR.

## Multi-model audit Phase C+D + v3.4.0 (branch `fix/multi-audit-phase-cd-v3.4.0`)

Scope = synthesis rows 8,7,30,31,25,24,28,17,19,20 (C) and
5,40,14,41,43,47,48,23 (D) only; NOT-do list binding (no Teredo,
UDP/DAST/PyPI/SQLCipher, exit-code renumber, passphrase env split,
wholesale ruff-S/mypy). Decisions: synthesis defaults — row 5
known-product allowlist + 50 distinct cap (empty counts); row 7
env-dir error vs candidate skip, mkdtemp temp; row 30 warn-not-force
on existing output dir; row 14 WAL with backup journal reset to
DELETE + sidecar cleanup/perms (backup interplay verified by
DB-01 tests); row 23 SHA pins verified via git ls-remote
(checkout v4 11d5960, setup-python v5 a26af69), --require-hashes
skipped per synthesis. Rows 29/37/6 decisions not in C+D scope.
Release prep: version 3.4.0, CHANGELOG `[3.4.0] - 2026-12-14`,
README/website 1099, `docs/release-notes-v3.4.0.md`.
Tests: `tests/test_multi_audit_phase_cd.py` (24: SSH cap/deadlock/
exit-status, WinRM cap+warning, symlink/ownership/temp/platformdirs,
log/DB perms, legacy symlink, warnings, wait_for/session/severity,
allowlist/cap, SARIF fingerprint/IPv6, WAL, SHA/badge/SECURITY,
CLI integration all-formats + `--fail-on`); existing assertions
updated for intended behavior (unknown severity LOW, unique temp
fallback, distinct-keys stats, SECURITY 3.4.x).
Verification: full suite + coverage, ruff/mypy/py_compile,
`--version`, loopback smoke recorded in the PR.


## v3.4.1 — audit decisions rows 29/37/6 (2026-12-14)

Row 29: CGNAT 100.64.0.0/10 removed from INTERNAL_NETWORKS
(attestation required; behavior change in CHANGELOG). Row 37:
--concurrency flag (default 200, fd clamp in NetworkScanner
unchanged, validated >=1); --rate default 0 kept + documented.
Row 6: CIRCL API paginates list endpoints with page/per_page
(verified in CIRCL Vulnerability-Lookup API docs); _fetch_records
pages 25/page to MAX_RESULTS=200, short page stops, extra pages
rate-limited + counted, cap states truncation limitation.
Tests: tests/test_decisions_v341.py (5, red pre-fix: CGNAT incl.
mapped form, flag help/validation, pagination 60, cap 200/8 pages,
short page); test_scope CGNAT expectation flipped to False.

## v3.4.2 — v3.4.1 re-audit patch (2026-12-15)

Three re-audits of v3.4.1 (ChatGPT/Claude/DeepSeek), 39 claims
verified claim-by-claim, no Critical/High. Confirmed patch items:
R1 EPERM/EACCES moved out of _CLOSED_ERRNOS to not-tested partial
(scan_port + discovery probe; EINVAL stays closed); SEC-01 explicit
SSH banner/auth/channel timeouts (15/30/15, was Paramiko 3600 s
channel default); R2 pinned_connect per-attempt floor 2 s with
overall cap timeout+floor; R3 CIRCL timeout per page, later-page
timeout keeps gathered records + truncation limitation, first-page
timeout stays outage; R5 bidi/zero-width log escaping; R8 stats
annotation Dict[str, Any]; R9 IPv6-loopback/root test skips.
Row 13 autoescape regression test already existed
(test_report_generator/test_scan_limitations), not duplicated.
Decision-gated rows (Windows ACL, ruleset approvals, metadata
literals, rate default) excluded.
Tests: tests/test_reaudit_v342.py (11, red pre-fix).
Verification: 1114 passed, 1 skipped, 90.08% coverage (gate 89),
ruff/mypy clean, --version 3.4.2, loopback all-format smoke with
--fail-on critical exit 0.
