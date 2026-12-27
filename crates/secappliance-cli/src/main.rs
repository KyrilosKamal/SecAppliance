//! SecAppliance v4.0.0 (Rust Edition) CLI.
//! Mirrors the Python `scan` command; WinRM removed — Windows assessment
//! is OpenSSH + PowerShell. Exit codes: 0 ok, 1 error, 2 usage/fail-on, 130 cancelled.

use anyhow::Result;
use clap::{Parser, Subcommand, ValueEnum};
use secappliance_auth::SshRunner as _;
use secappliance_core::coverage::Coverage;
use secappliance_core::scope::{
    count_hosts, expand_hosts, is_excluded, is_internal_target, is_multi_host, parse_excludes,
};
use secappliance_core::{Finding, Severity};
use secappliance_scanner::RateLimiter;
use secappliance_storage::Storage;
use serde::Deserialize;
use std::collections::HashSet;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

const VERSION: &str = "4.0.1";

#[derive(Parser)]
#[command(
    name = "secappliance",
    version = VERSION,
    about = "SecAppliance — Network Security Scanner (Rust Edition)",
    long_about = "SecAppliance — Network Security Scanner (Rust Edition)\n\n\
        Host discovery, TCP scanning, banner/service fingerprinting, web and \
        TLS assessment, offline vulnerability signatures with optional online \
        enrichment, credentialed Linux SSH and Windows OpenSSH + PowerShell \
        assessment, and HTML/JSON/SARIF reports. A default scan makes zero \
        external calls.\n\n\
        All scan flags live on the `scan` subcommand — run \
        `secappliance scan --help` for the full list (--target, --ports, \
        --web-ports, --format, --online, --username/--ssh-key, \
        --windows-assessment, --fail-on, and more).",
    after_help = "Examples:\n  \
        secappliance scan -t 192.168.1.0/24 --operator \"Your Name\" --i-have-authorization\n  \
        secappliance scan -t 10.0.0.5 --ports 1-1024 --web-ports 80,443 --format all\n  \
        secappliance scan -t 10.0.0.10 --online --fail-on high\n\n\
        Authorized use only: scan only systems you own or have explicit \
        written permission to test."
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Cmd>,
}

#[derive(Subcommand)]
enum Cmd {
    /// Scan a target network for vulnerabilities.
    Scan(ScanArgs),
}

#[derive(clap::Args, Debug)]
struct ScanArgs {
    #[arg(
        short = 't',
        long = "target",
        required = true,
        help = "Target IP, CIDR or hostname"
    )]
    target: String,
    #[arg(short = 'o', long = "output-dir", default_value = "reports")]
    output_dir: PathBuf,
    #[arg(short = 'w', long = "web-ports", default_value = "80,443,8080,8443")]
    web_ports: String,
    #[arg(short = 'p', long = "ports", default_value = "1-1024")]
    ports: String,
    #[arg(short = 'u', long = "username", help = "Remote SSH username")]
    username: Option<String>,
    #[arg(
        short = 'a',
        long = "auth-type",
        default_value = "ssh",
        help = "Authentication protocol (ssh only; WinRM removed in v4.0.0)"
    )]
    auth_type: String,
    #[arg(
        long = "ssh-key",
        alias = "key-file",
        help = "SSH private key for credentialed collection (requires --username --auth-type ssh)"
    )]
    ssh_key: Option<PathBuf>,
    #[arg(
        long = "ssh-executable",
        help = "Explicit OpenSSH client path (default: SECAPPLIANCE_SSH_EXECUTABLE env or PATH search; verified with `ssh -V` at startup when credentials are used)"
    )]
    ssh_executable: Option<PathBuf>,
    #[arg(short = 'v', long = "verbose")]
    verbose: bool,
    #[arg(
        long = "accept-invalid-certs",
        help = "Skip TLS certificate validation for web checks (insecure)"
    )]
    accept_invalid_certs: bool,
    #[arg(
        long = "force",
        help = "Allow targets larger than /16 and workloads above the cap"
    )]
    force: bool,
    #[arg(
        long = "online",
        help = "Enable online CVE lookups (CIRCL) + KEV/EPSS enrichment"
    )]
    online: bool,
    #[arg(long = "offline", help = "Explicit offline mode (the default)")]
    offline: bool,
    #[arg(long = "no-discovery")]
    no_discovery: bool,
    #[arg(long = "discovery-timeout", default_value_t = 2.0)]
    discovery_timeout: f64,
    #[arg(long = "discovery-ports")]
    discovery_ports: Option<String>,
    #[arg(
        long = "creds-all-hosts",
        help = "Confirm sending credentials to every alive host"
    )]
    creds_all_hosts: bool,
    #[arg(long = "exclude", help = "Address/CIDR to exclude (repeatable)")]
    exclude: Vec<String>,
    #[arg(long = "max-hosts", default_value_t = 0)]
    max_hosts: u64,
    #[arg(
        long = "i-have-authorization",
        help = "Attest you are authorised to scan this target"
    )]
    i_have_authorization: bool,
    #[arg(
        long = "rate",
        default_value_t = 0.0,
        help = "Max new connection attempts/sec (0 = unlimited)"
    )]
    rate: f64,
    #[arg(long = "concurrency", default_value_t = 200)]
    concurrency: usize,
    #[arg(long = "operator")]
    operator: Option<String>,
    #[arg(
        long = "format",
        default_value = "html",
        help = "html, json, sarif or all"
    )]
    format: String,
    #[arg(long = "dns-timeout", default_value_t = 2.0)]
    dns_timeout: f64,
    #[arg(
        long = "fail-on",
        help = "critical|high|medium|low — exit 2 if matched"
    )]
    fail_on: Option<String>,
    #[arg(
        long = "config",
        help = "TOML config file (rate, concurrency, format, online, ssh_port, windows_assessment)"
    )]
    config: Option<PathBuf>,
    // ---- Windows remote assessment (OpenSSH + PowerShell) ----
    #[arg(
        long = "windows-assessment",
        help = "Run Windows assessment over SSH/PowerShell (requires --i-have-authorization and a username)"
    )]
    windows_assessment: bool,
    #[arg(long = "ssh-port", default_value_t = 22)]
    ssh_port: u16,
    #[arg(
        long = "windows-username",
        help = "Windows SSH username (overrides --username)"
    )]
    windows_username: Option<String>,
    #[arg(
        long = "windows-auth",
        default_value = "",
        help = "key | password (default: key if --ssh-key given, else password)"
    )]
    windows_auth: String,
    #[arg(
        long = "windows-collect",
        default_value = "inventory,network,security,events",
        help = "Comma list: inventory,network,security,events"
    )]
    windows_collect: String,
    #[arg(
        long = "windows-allow-scripts",
        help = "Explicitly authorize PowerShell script (multi-line) execution"
    )]
    windows_allow_scripts: bool,
    #[arg(long = "windows-event-hours", default_value_t = 24)]
    windows_event_hours: u32,
    #[arg(long = "windows-event-max", default_value_t = 200)]
    windows_event_max: u32,
}

#[derive(Debug, Deserialize, Default)]
struct FileConfig {
    rate: Option<f64>,
    concurrency: Option<usize>,
    format: Option<String>,
    online: Option<bool>,
    ssh_port: Option<u16>,
    windows_assessment: Option<bool>,
}

fn parse_ports(s: &str) -> Result<Vec<u16>, String> {
    let mut out = Vec::new();
    for part in s.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        if let Some((a, b)) = part.split_once('-') {
            let (a, b): (u16, u16) = (
                a.parse()
                    .map_err(|_| format!("invalid port range '{part}'"))?,
                b.parse()
                    .map_err(|_| format!("invalid port range '{part}'"))?,
            );
            if a == 0 || b < a {
                return Err(format!("invalid port range '{part}'"));
            }
            out.extend(a..=b);
        } else {
            let p: u16 = part.parse().map_err(|_| format!("invalid port '{part}'"))?;
            if p == 0 {
                return Err("port must be >= 1".into());
            }
            out.push(p);
        }
    }
    out.dedup();
    Ok(out)
}

fn parse_formats(s: &str) -> Result<Vec<String>, String> {
    match s.to_ascii_lowercase().as_str() {
        "all" => Ok(vec!["html".into(), "json".into(), "sarif".into()]),
        f @ ("html" | "json" | "sarif") => Ok(vec![f.into()]),
        _ => Err(format!(
            "invalid --format '{s}': use html, json, sarif or all"
        )),
    }
}

fn data_dir() -> PathBuf {
    if let Ok(v) = std::env::var("SECAPPLIANCE_DATA_DIR") {
        if !v.trim().is_empty() {
            return PathBuf::from(v.trim()).expand_home();
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        let p = PathBuf::from(home).join(".local/share/SecAppliance");
        if std::fs::create_dir_all(&p).is_ok() {
            return p;
        }
    }
    let p = std::env::temp_dir().join("SecAppliance");
    let _ = std::fs::create_dir_all(&p);
    p
}

trait ExpandHome {
    fn expand_home(self) -> PathBuf;
}
impl ExpandHome for PathBuf {
    fn expand_home(self) -> PathBuf {
        let s = self.to_string_lossy();
        if let Some(rest) = s.strip_prefix("~/") {
            if let Ok(home) = std::env::var("HOME") {
                return PathBuf::from(home).join(rest);
            }
        }
        self
    }
}

fn fail(msg: impl Into<String>) -> ! {
    eprintln!("Error: {}", msg.into());
    std::process::exit(1);
}

#[tokio::main(flavor = "multi_thread")]
async fn main() {
    let cli = Cli::parse();
    match cli.command {
        Some(Cmd::Scan(args)) => {
            run(args).await;
        }
        None => {
            use clap::CommandFactory;
            let _ = Cli::command().print_help();
            println!();
        }
    }
}

async fn run(mut args: ScanArgs) {
    // Config file (CLI defaults yield to explicit config only where CLI unset-ish)
    if let Some(cfg) = &args.config {
        match std::fs::read_to_string(cfg)
            .ok()
            .and_then(|t| toml::from_str::<FileConfig>(&t).ok())
        {
            Some(fc) => {
                if args.rate == 0.0 {
                    if let Some(r) = fc.rate {
                        args.rate = r;
                    }
                }
                if args.concurrency == 200 {
                    if let Some(c) = fc.concurrency {
                        args.concurrency = c;
                    }
                }
                if args.format == "html" {
                    if let Some(f) = fc.format {
                        args.format = f;
                    }
                }
                if fc.online == Some(true) {
                    args.online = true;
                }
                if args.ssh_port == 22 {
                    if let Some(p) = fc.ssh_port {
                        args.ssh_port = p;
                    }
                }
                if fc.windows_assessment == Some(true) {
                    args.windows_assessment = true;
                }
            }
            None => fail(format!("cannot read config file {}", cfg.display())),
        }
    }
    tracing_subscriber::fmt()
        .with_max_level(if args.verbose {
            tracing::Level::DEBUG
        } else {
            tracing::Level::INFO
        })
        .init();

    // ---- validation (before filesystem access, mirroring Python) ----
    let _formats = parse_formats(&args.format).unwrap_or_else(|e| fail(e));
    let _fail_on_validated = args
        .fail_on
        .as_ref()
        .map(|v| Severity::parse(v).unwrap_or_else(|| fail(format!("invalid --fail-on '{v}'"))));
    if args.online && args.offline {
        fail("--online and --offline cannot be combined");
    }
    let offline = !args.online;
    let web_ports = parse_ports(&args.web_ports).unwrap_or_else(|e| fail(e));
    let ports = parse_ports(&args.ports).unwrap_or_else(|e| fail(e));
    if ports.is_empty() {
        fail("no ports specified");
    }
    if args.discovery_timeout <= 0.0
        || args.dns_timeout <= 0.0
        || args.rate < 0.0
        || args.concurrency < 1
    {
        fail("timeouts must be > 0, rate >= 0, concurrency >= 1");
    }
    let excludes = parse_excludes(&args.exclude).unwrap_or_else(|e| fail(e.to_string()));
    let target = args.target.clone();

    if !args.i_have_authorization && !is_internal_target(&target) {
        fail("target is outside internal ranges. Pass --i-have-authorization to attest that you are authorised to scan it.");
    }
    if args.auth_type != "ssh" {
        fail(format!(
            "--auth-type '{}' is not supported in v4.0.0 (WinRM removed; use ssh)",
            args.auth_type
        ));
    }
    // Windows assessment gating
    let windows_username = args
        .windows_username
        .clone()
        .or_else(|| args.username.clone());
    if args.windows_assessment {
        if windows_username.is_none() {
            fail("--windows-assessment requires --windows-username or --username");
        }
        if !args.i_have_authorization {
            fail(
                "--windows-assessment requires explicit authorization: pass --i-have-authorization",
            );
        }
        if !args.windows_auth.is_empty()
            && args.windows_auth != "key"
            && args.windows_auth != "password"
        {
            fail("--windows-auth must be 'key' or 'password'");
        }
        if args.windows_auth == "key" && args.ssh_key.is_none() {
            fail("--windows-auth key requires --ssh-key");
        }
        secappliance_windows::models::parse_collect(&args.windows_collect)
            .unwrap_or_else(|e| fail(e.to_string()));
    }
    if let Some(key) = &args.ssh_key {
        if args.username.is_none() && args.windows_username.is_none() {
            fail("--ssh-key requires --username (or --windows-username)");
        }
        if !key.is_file() {
            fail(format!(
                "--ssh-key file is not a readable file: {}",
                key.display()
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Ok(m) = key.metadata() {
                let mode = m.permissions().mode() & 0o777;
                if mode & 0o077 != 0 {
                    eprintln!("Warning: ssh-key permissions {mode:04o}; chmod 600 recommended.");
                }
            }
        }
    }
    let effective_user = if args.windows_assessment {
        windows_username.clone()
    } else {
        args.username.clone()
    };
    let multi = is_multi_host(&target);
    if effective_user.is_some() && !args.creds_all_hosts && multi {
        fail("credentials would be sent to every host in the range. Pass --creds-all-hosts to confirm.");
    }
    if args.max_hosts > 0 {
        let c = count_hosts(&target, &excludes, args.max_hosts as u128);
        if c > args.max_hosts as u128 {
            fail(format!("target expands to more than {} hosts. Narrow the target, add --exclude, or raise --max-hosts.", args.max_hosts));
        }
    }

    // ---- resolve hosts (pinned, excludes applied) ----
    let dns_timeout = Duration::from_secs_f64(args.dns_timeout);
    let hosts: Vec<IpAddr> = if let Ok(ip) = target.parse::<IpAddr>() {
        if is_excluded(ip, &excludes) {
            fail("target is excluded.");
        }
        vec![ip]
    } else if target.parse::<ipnet::IpNet>().is_ok() {
        let cap = if args.force { 0 } else { 65537 };
        let mut v =
            expand_hosts(&target, &excludes, cap, 0).unwrap_or_else(|e| fail(e.to_string()));
        if !args.force && v.len() > 65536 {
            fail("target expands beyond /16; narrow it or pass --force.");
        }
        if v.len() > 1_000_000 {
            fail("target too large even with --force (1,000,000 host cap)");
        }
        if !args.force && cap > 0 && v.len() > 65536 {
            v.truncate(65536);
        }
        v
    } else {
        let resolved = secappliance_network::resolve_host(&target, 443, dns_timeout)
            .await
            .unwrap_or_else(|e| fail(format!("could not resolve '{target}': {e}")));
        if resolved.is_empty() {
            fail(format!("target '{target}' resolved to no addresses"));
        }
        let allowed: Vec<IpAddr> = resolved
            .iter()
            .copied()
            .filter(|ip| !is_excluded(*ip, &excludes))
            .collect();
        if allowed.is_empty() {
            fail(format!(
                "target '{target}' resolves only to excluded addresses"
            ));
        }
        if effective_user.is_some() && !args.creds_all_hosts && allowed.len() > 1 {
            fail("target resolves to multiple addresses; credentials would be sent to every host. Pass --creds-all-hosts.");
        }
        allowed
    };
    if hosts.is_empty() {
        fail("no hosts to scan after exclusions");
    }

    // ---- credentials (never argv; prompt or env) ----
    let env_pw = std::env::var("SECAPPLIANCE_PASSWORD")
        .ok()
        .filter(|s| !s.is_empty());
    let mut creds: Option<secappliance_auth::SshConfig> = if let Some(user) = effective_user.clone()
    {
        let auth = if let Some(key) = &args.ssh_key {
            if env_pw.is_some() {
                eprintln!("Warning: key passphrase taken from SECAPPLIANCE_PASSWORD (visible in process environment).");
            }
            secappliance_auth::SshAuth::Key {
                key_file: key.clone(),
                passphrase: env_pw.clone(),
            }
        } else {
            let pw = match env_pw.clone() {
                Some(p) => {
                    eprintln!("Warning: password taken from SECAPPLIANCE_PASSWORD (visible in process environment). Prefer the no-echo prompt.");
                    p
                }
                None => {
                    #[cfg(unix)]
                    {
                        rpassword::prompt_password(format!("Password for {user}@{target}: "))
                            .unwrap_or_else(|_| fail("no password provided"))
                    }
                    #[cfg(not(unix))]
                    {
                        rpassword::prompt_password(format!("Password for {user}@{target}: "))
                            .unwrap_or_else(|_| fail("no password provided"))
                    }
                }
            };
            if pw.is_empty() {
                fail("no password provided");
            }
            secappliance_auth::SshAuth::Password(pw)
        };
        Some(secappliance_auth::SshConfig {
            username: user,
            port: args.ssh_port,
            auth,
            known_hosts: None,
            connect_timeout: Duration::from_secs(10),
            command_timeout: Duration::from_secs(60),
            max_output_bytes: secappliance_auth::MAX_OUTPUT_BYTES,
            ssh_executable: None,
        })
    } else {
        None
    };

    // SSH client dependency: detect + verify at startup whenever
    // credentials will be used; fail with an actionable message.
    if let Some(cfg) = creds.as_mut() {
        let explicit = args
            .ssh_executable
            .clone()
            .or_else(|| std::env::var_os("SECAPPLIANCE_SSH_EXECUTABLE").map(PathBuf::from));
        match secappliance_auth::detect_ssh_client(explicit.as_deref()).await {
            Ok(info) => {
                println!("SSH client: {} ({})", info.path.display(), info.version_raw);
                cfg.ssh_executable = Some(info.path);
            }
            Err(e) => fail(format!("{e}")),
        }
    }

    let scope = serde_json::json!({
        "target": target, "exclude": args.exclude, "max_hosts": args.max_hosts,
        "rate": args.rate, "offline": offline, "credentialed": creds.is_some(),
        "auth_type": if creds.is_some() { serde_json::json!("ssh") } else { serde_json::Value::Null },
        "creds_all_hosts": args.creds_all_hosts, "authorized": args.i_have_authorization,
        "web_ports": web_ports, "ports": ports, "force": args.force,
        "dns_timeout": args.dns_timeout, "ssh_port": args.ssh_port,
        "windows_assessment": args.windows_assessment,
        "windows_collect": if args.windows_assessment { args.windows_collect.clone() } else { String::new() },
        "accept_invalid_certs": args.accept_invalid_certs,
        "resolved_addresses": hosts.iter().map(|h| h.to_string()).collect::<Vec<_>>(),
    });

    let db_path = data_dir().join("secappliance.db");
    std::fs::create_dir_all(&args.output_dir)
        .unwrap_or_else(|e| fail(format!("cannot create output dir: {e}")));

    let scan_ref: Arc<StdMutex<Option<(PathBuf, i64)>>> = Arc::new(StdMutex::new(None));
    let scan_ref2 = scan_ref.clone();
    let run_fut = run_scan(
        &args, &web_ports, &ports, &hosts, creds, &scope, &db_path, offline, &scan_ref2,
    );
    let code = tokio::select! {
        res = run_fut => match res {
            Ok(c) => c,
            Err(e) => { eprintln!("Error: {e:#}"); 1 }
        },
        _ = tokio::signal::ctrl_c() => {
            eprintln!("\nScan cancelled by user.");
            if let Some((path, id)) = scan_ref.lock().unwrap().clone() {
                if let Ok(s) = Storage::open(&path) { let _ = s.mark_status(id, "cancelled"); }
            }
            130
        }
    };
    std::process::exit(code);
}

#[allow(clippy::too_many_arguments)]
async fn run_scan(
    args: &ScanArgs,
    web_ports: &[u16],
    ports: &[u16],
    hosts: &[IpAddr],
    creds: Option<secappliance_auth::SshConfig>,
    scope: &serde_json::Value,
    db_path: &std::path::Path,
    offline: bool,
    scan_ref: &StdMutex<Option<(PathBuf, i64)>>,
) -> Result<i32> {
    let storage = Storage::open(db_path)?;
    let operator = args
        .operator
        .clone()
        .unwrap_or_else(|| std::env::var("USER").unwrap_or_else(|_| "unknown".into()));
    let scan_id = storage.create_scan(&args.target, &operator, scope)?;
    *scan_ref.lock().unwrap() = Some((db_path.to_path_buf(), scan_id));
    println!("Scan started with ID: {scan_id}");
    if offline {
        println!("Offline mode (default): no external calls; local signatures only. Pass --online for CIRCL/KEV/EPSS enrichment.");
    }

    // signatures
    let sig_path = find_config("signatures.json");
    let (sigs, sig_errors) = secappliance_vuln::load_signatures(&sig_path).unwrap_or_else(|_| {
        (
            Default::default(),
            vec![format!("could not load {sig_path}")],
        )
    });
    let cve_path = find_config("cve_signatures.json");
    let cve_db = secappliance_vuln::load_cve_db(&cve_path).unwrap_or_default();

    let limiter = RateLimiter::new(args.rate);
    let semaphore = secappliance_scanner::bounded_semaphore(args.concurrency);
    let mut coverage = Coverage::default();
    let mut notes: Vec<String> = sig_errors
        .iter()
        .map(|e| format!("Signature file problem: {e}"))
        .collect();
    if offline {
        notes.push("Online CVE/KEV/EPSS sources were not queried (offline default); pass --online to enable them. Absence of online findings is not a clean result.".into());
    }

    // discovery for multi-host targets
    let extra_disc: Vec<u16> = args
        .discovery_ports
        .as_ref()
        .map(|s| parse_ports(s).unwrap_or_default())
        .unwrap_or_default();
    let mut disc_ports: Vec<u16> = vec![22, 80, 443, 445, 3389];
    disc_ports.extend(extra_disc);
    disc_ports.extend(web_ports.iter().copied());
    disc_ports.sort();
    disc_ports.dedup();
    let mut live_hosts: Vec<IpAddr> = Vec::new();
    if !args.no_discovery && hosts.len() > 1 {
        for ip in hosts {
            limiter.acquire().await;
            let alive = secappliance_network::is_alive(
                *ip,
                &disc_ports,
                Duration::from_secs_f64(args.discovery_timeout),
                &semaphore,
                &limiter,
            )
            .await;
            coverage.record(
                "discovery",
                &ip.to_string(),
                if alive { "success" } else { "skipped" },
                "",
            );
            if alive {
                live_hosts.push(*ip);
            }
        }
        if live_hosts.is_empty() && !hosts.is_empty() {
            notes.push("Host discovery: no target host answered on discovery ports; results are incomplete.".into());
        }
    } else {
        live_hosts = hosts.to_vec();
    }

    let opts = secappliance_network::ScanOptions {
        connect_timeout: Duration::from_secs(3),
        banner_wait: Duration::from_millis(800),
        concurrency: args.concurrency,
        grab_banners: true,
    };
    let web_client =
        secappliance_web::WebClient::new(Duration::from_secs(10), args.accept_invalid_certs);
    let mut enricher = if args.online {
        Some(secappliance_vuln::OnlineEnricher::new(Duration::from_secs(
            15,
        )))
    } else {
        None
    };
    let mut windows_results: Vec<serde_json::Value> = Vec::new();
    let mut linux_results: Vec<serde_json::Value> = Vec::new();

    for ip in &live_hosts {
        let host = secappliance_network::scan_host(*ip, ports, &opts, &semaphore, &limiter).await;
        let hid = storage.insert_host(scan_id, &host)?;
        coverage.record("network", &ip.to_string(), "success", "");
        let mut findings: Vec<Finding> = Vec::new();
        for p in &host.ports {
            findings.extend(secappliance_vuln::port_rule_findings(
                &sigs,
                &ip.to_string(),
                p.port,
            ));
            if let Some(banner) = &p.banner {
                findings.extend(secappliance_vuln::match_banner(
                    &cve_db,
                    banner,
                    &ip.to_string(),
                    Some(p.port),
                ));
            }
        }
        // web + tls for open web ports
        for p in &host.ports {
            if !web_ports.contains(&p.port) {
                continue;
            }
            let is_https_port = matches!(p.port, 443 | 8443);
            let scheme = if is_https_port { "https" } else { "http" };
            let url = format!("{scheme}://{ip}:{}", p.port);
            let allowed_hosts: HashSet<String> = hosts.iter().map(|h| h.to_string()).collect();
            let target_owned = args.target.clone();
            let resp = web_client
                .fetch_scoped(&url, &|u: &str| {
                    url::Url::parse(u)
                        .ok()
                        .map(|pu| {
                            let h = pu.host_str().unwrap_or("");
                            allowed_hosts.contains(h)
                                || h == target_owned
                                || pu.host_str().map(|_| h == ip.to_string()).unwrap_or(false)
                        })
                        .unwrap_or(false)
                })
                .await;
            match resp {
                Ok(r) => {
                    coverage.record("web", &ip.to_string(), "success", "");
                    let mut fs = secappliance_web::validate_header_values(
                        &r.headers,
                        scheme == "https",
                        &ip.to_string(),
                        Some(p.port),
                    );
                    fs.extend(secappliance_vuln::header_rule_findings(
                        &sigs,
                        &r.headers,
                        scheme == "https",
                        &ip.to_string(),
                        Some(p.port),
                    ));
                    for f in fs {
                        let mut f = f;
                        if f.target_url.is_none() {
                            f.target_url = Some(r.url.clone());
                        }
                        findings.push(f);
                    }
                    if is_https_port {
                        let a = secappliance_tls::probe_tls(
                            &ip.to_string(),
                            p.port,
                            &ip.to_string(),
                            Duration::from_secs(5),
                        )
                        .await;
                        if a.handshake == "rejected" {
                            coverage.record(
                                "tls",
                                &ip.to_string(),
                                "handshake_rejected",
                                "TLS handshake rejected",
                            );
                        }
                        findings.extend(secappliance_tls::tls_findings(&a));
                    }
                }
                Err(secappliance_web::WebError::OutOfScope(u)) => {
                    let msg = format!(
                        "Web redirect for {ip}:{} left authorized scope ({u}); not followed.",
                        p.port
                    );
                    notes.push(msg.clone());
                    coverage.record("web", &ip.to_string(), "out_of_scope_redirect", &msg);
                }
                Err(e) => {
                    coverage.record("web", &ip.to_string(), "request_failed", &e.to_string());
                }
            }
        }
        // online enrichment (opt-in)
        if let Some(enr) = enricher.as_mut() {
            for p in &host.ports {
                if let Some(banner) = &p.banner {
                    let product = p
                        .service_name
                        .clone()
                        .unwrap_or_else(|| banner.split('/').next().unwrap_or("").into());
                    let version =
                        secappliance_core::versioning::extract_version_after(&product, banner)
                            .unwrap_or_default();
                    if product.is_empty() || version.is_empty() {
                        continue;
                    }
                    match enr.enrich(&product, &version).await {
                        Ok(list) => {
                            for c in &list {
                                storage
                                    .insert_online_cve(
                                        hid, &c.cve_id, &c.summary, c.cvss, c.kev, c.epss,
                                    )
                                    .ok();
                                if c.cvss.unwrap_or(0.0) >= 7.0 || c.kev {
                                    let sev = if c.cvss.unwrap_or(0.0) >= 9.0 {
                                        Severity::Critical
                                    } else {
                                        Severity::High
                                    };
                                    let mut f = Finding::new(format!("{} (online)", c.cve_id), sev);
                                    f.description = c.summary.clone();
                                    f.remediation = "See vendor advisory for this CVE.".into();
                                    f.host_ip = Some(ip.to_string());
                                    f.port = Some(p.port);
                                    f.evidence = serde_json::json!({"cve": c.cve_id, "cvss": c.cvss, "kev": c.kev, "epss": c.epss, "match_type": "online"});
                                    f.source = "online".into();
                                    findings.push(f);
                                }
                            }
                        }
                        Err(e) => {
                            coverage.record("enrichment", &ip.to_string(), "failed", &e.to_string())
                        }
                    }
                }
            }
        }
        // dedupe findings by (title, host, port)
        let mut seen = HashSet::new();
        for f in findings {
            let key = format!("{}|{:?}|{:?}", f.title, f.host_ip, f.port);
            if seen.insert(key) {
                storage.insert_finding(hid, &f)?;
            }
        }

        // credentialed remote assessment (only if auth port scanned open)
        if let Some(cfg) = &creds {
            let scanned =
                ports.contains(&args.ssh_port) || args.ssh_port == 22 && ports.contains(&22);
            let open = host.ports.iter().any(|p| p.port == args.ssh_port);
            if !scanned {
                notes.push(format!("Credentialed collection for {ip} was skipped: auth port {} was not scanned, so no credentials were sent. Include it in --ports to enable collection.", args.ssh_port));
            } else if !open {
                notes.push(format!("Credentialed collection for {ip} was skipped: SSH service is not open on port {}, so no credentials were sent.", args.ssh_port));
            } else if args.windows_assessment {
                let runner: Arc<dyn secappliance_auth::SshRunner> =
                    secappliance_windows::connection::make_runner(cfg.clone(), 5);
                let opts_w = secappliance_windows::AssessOptions {
                    collect: secappliance_windows::models::parse_collect(&args.windows_collect)
                        .unwrap(),
                    allow_scripts: args.windows_allow_scripts,
                    event_options: secappliance_windows::EventLogOptions {
                        hours: args.windows_event_hours,
                        max_events: args.windows_event_max,
                        logs: vec![
                            "Security".into(),
                            "System".into(),
                            "Microsoft-Windows-PowerShell/Operational".into(),
                        ],
                    },
                    max_connections: 5,
                };
                match secappliance_windows::assess_windows(
                    runner,
                    &ip.to_string(),
                    args.i_have_authorization,
                    &opts_w,
                )
                .await
                {
                    Ok(res) => {
                        for f in &res.findings {
                            let mut f = f.clone();
                            if f.host_ip.is_none() {
                                f.host_ip = Some(ip.to_string());
                            }
                            storage.insert_finding(hid, &f)?;
                        }
                        if !res.complete() {
                            let summary = res.status_summary();
                            notes.push(format!(
                                "Windows assessment for {ip} is INCOMPLETE: {summary}"
                            ));
                            for m in &res.modules {
                                if !m.status.ok() {
                                    coverage.record(
                                        "windows",
                                        &ip.to_string(),
                                        m.status.as_str(),
                                        &m.detail,
                                    );
                                }
                            }
                        } else {
                            coverage.record("windows", &ip.to_string(), "success", "");
                        }
                        windows_results
                            .push(serde_json::to_value(&res).unwrap_or(serde_json::Value::Null));
                    }
                    Err(e) => {
                        notes.push(format!("Windows assessment for {ip} failed: {e}"));
                        coverage.record("windows", &ip.to_string(), "failed", &e.to_string());
                    }
                }
            } else {
                // Linux SSH assessment
                let runner =
                    std::sync::Arc::new(secappliance_auth::SystemSshRunner::new(cfg.clone(), 5));
                match secappliance_auth::collect_linux(&*runner, &ip.to_string()).await {
                    Ok(v) => {
                        coverage.record("collection", &ip.to_string(), "success", "");
                        linux_results.push(serde_json::json!({"host": ip.to_string(), "data": v}));
                    }
                    Err(e) => {
                        let detail = secappliance_core::scrub(
                            &e.detail,
                            &runner
                                .secrets()
                                .iter()
                                .map(|s| s.as_str())
                                .collect::<Vec<_>>(),
                        );
                        notes.push(format!(
                            "SSH collection for {ip} failed ({:?}): {detail}",
                            e.kind
                        ));
                        coverage.record("collection", &ip.to_string(), "failed", &detail);
                    }
                }
            }
        }
    }

    if !windows_results.is_empty() {
        let p = args
            .output_dir
            .join(format!("windows_assessment_{scan_id}.json"));
        let _ = std::fs::write(
            &p,
            serde_json::to_string_pretty(&windows_results).unwrap_or_default(),
        );
        for r in &windows_results {
            if let Some(summary) = r.get("status_summary") {
                println!("Windows assessment {}: collected={} permission_restricted={} unsupported={} failed={} complete={}",
                    r["host"], join_arr(summary, "collected"), join_arr(summary, "permission_restricted"),
                    join_arr(summary, "unsupported"), join_arr(summary, "failed"),
                    r["complete"].as_bool().unwrap_or(false));
            }
        }
    }
    if !linux_results.is_empty() {
        let p = args
            .output_dir
            .join(format!("linux_assessment_{scan_id}.json"));
        let _ = std::fs::write(
            &p,
            serde_json::to_string_pretty(&linux_results).unwrap_or_default(),
        );
    }

    notes.extend(coverage.failure_notes());
    let status = coverage.status();
    storage.finish_scan(scan_id, status.as_str(), &coverage, &notes)?;
    if status.as_str() == "partial" {
        println!("Scan partial: some checks failed; see Scan Limitations and coverage in the report. ({})", coverage.completeness());
    }

    let data = storage.load_scan(scan_id)?;
    let formats_v: Vec<String> = formats_from(args);
    let paths = secappliance_report::generate_reports(
        &data,
        &args.output_dir,
        &formats_v,
        VERSION,
        scan_id,
    )?;
    for (fmt, p) in &paths {
        println!("{} report generated: {}", fmt.to_uppercase(), p);
    }

    if let Some(threshold) = parse_fail_on(args) {
        let counts = secappliance_report::severity_counts(&data);
        let matched = secappliance_report::gate_count_at_or_above(&counts, threshold);
        if matched > 0 {
            eprintln!(
                "{matched} finding(s) at or above {} (--fail-on)",
                threshold.as_str()
            );
            return Ok(2);
        }
    }
    Ok(0)
}

fn formats_from(args: &ScanArgs) -> Vec<String> {
    parse_formats(&args.format).unwrap_or_else(|_| vec!["html".into()])
}
fn parse_fail_on(args: &ScanArgs) -> Option<Severity> {
    args.fail_on.as_ref().and_then(|v| Severity::parse(v))
}
fn join_arr(v: &serde_json::Value, key: &str) -> String {
    v[key]
        .as_array()
        .map(|a| {
            a.iter()
                .map(|x| x.to_string())
                .collect::<Vec<_>>()
                .join(",")
        })
        .unwrap_or_default()
}

fn find_config(name: &str) -> String {
    // Walk up from cwd / exe dir looking for config/<name> (dev layout + installed).
    let mut candidates: Vec<PathBuf> = vec![PathBuf::from("config").join(name)];
    if let Ok(dir) = std::env::var("SECAPPLIANCE_CONFIG_DIR") {
        if !dir.is_empty() {
            candidates.push(PathBuf::from(dir).join(name));
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            candidates.push(dir.join("config").join(name));
            candidates.push(dir.join("../config").join(name));
        }
    }
    for c in candidates {
        if c.is_file() {
            return c.display().to_string();
        }
    }
    format!("config/{name}")
}

// ValueEnum helper kept for clap API parity (auth-type is free-form validated in run()).
#[allow(dead_code)]
#[derive(ValueEnum, Clone, Debug)]
enum AuthTypeArg {
    Ssh,
}
