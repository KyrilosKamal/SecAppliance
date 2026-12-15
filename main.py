"""
SecAppliance Command Line Interface.
"""
import asyncio
import getpass
import sys
import os
import logging
import shutil
import tempfile
from enum import Enum
from pathlib import Path
from typing import Optional, List

import click
import typer
from rich.console import Console
from rich.markup import escape as _markup_escape

from core.database import DatabaseManager
from core.network_scanner import (
    DISCOVERY_PORTS,
    NetworkScanner,
    is_multi_host,
    resolve_hostname_addresses_async,
)
from utils.fs_permissions import ensure_private_dir
from utils.net_utils import dns_failure_reason
from utils.scope import (
    build_scope,
    count_hosts,
    filter_excluded_addresses,
    is_excluded,
    is_internal_target,
    parse_excludes,
)
from utils.rate_limit import make_limiter
from core.coverage import merge_coverage, scan_status_for_coverage
from core.web_scanner import WebScanner
from core.report_generator import HTMLReportGenerator, gate_count_at_or_above
from utils.logger import attach_file_handler, logger

#: Single source of truth for the release version (also printed by --version).
__version__ = "3.4.2"


class AuthType(str, Enum):
    """Authentication protocol used for deep connection collection."""
    winrm = "winrm"
    ssh = "ssh"


app = typer.Typer(name="secappliance", help="SecAppliance - Network Security Scanner")
# Configure Console for PyInstaller compatibility: when frozen (no console), use safe settings
if getattr(sys, 'frozen', False) and hasattr(sys, '_MEIPASS'):
    # Running in PyInstaller bundle
    console = Console(force_terminal=False, no_color=True)
else:
    # Running in normal Python environment
    console = Console()


def _esc(value) -> str:
    """Escape operator/hostile text for Rich markup (row 27).

    Interpolating raw values into ``console.print(f"[red]{exc}[/red]")``
    let a ``[/foo]`` in a target/port/exception crash the CLI with
    MarkupError instead of printing the error.
    """
    return _markup_escape(str(value))


class DataDirError(Exception):
    """An explicitly configured data directory cannot be used."""

    def __init__(self, path: Path, reason: str):
        super().__init__(f"{path}: {reason}")
        self.path = path
        self.reason = reason


#: Set once, so the "using SECAPPLIANCE_DATA_DIR" line is logged a single time.
_data_dir_logged = False

#: (new_dir, legacy_dir, chosen_dir) once the legacy (doubled) Windows
#: data directory has been checked, so repeat calls in one process
#: neither re-copy nor re-warn and always agree on the directory —
#: including when a failed migration fell back to the legacy one.
_legacy_migration_cache: Optional[tuple] = None


def _dir_has_data(path: Path, ignore: Optional[Path] = None) -> bool:
    """True when *path* exists and holds anything besides *ignore*.

    The writability probe file does not count as data.
    """
    try:
        entries = list(path.iterdir())
    except OSError:
        return False
    return any(
        entry.name != ".write_check"
        and (ignore is None or entry != ignore)
        for entry in entries
    )


def _migrate_legacy_data_dir(new_dir: Path, legacy_dir: Path) -> Path:
    """Copy data from the old doubled Windows directory into *new_dir*.

    DOC-01: ``platformdirs.user_data_dir("SecAppliance")`` used to
    resolve to ``%LOCALAPPDATA%\\SecAppliance\\SecAppliance`` on Windows
    (the default appauthor repeats the app name); with
    ``appauthor=False`` it is ``%LOCALAPPDATA%\\SecAppliance`` — the
    parent of the old directory. When the old directory holds data and
    the new one does not, the contents are copied (merged, never
    overwriting, old directory left untouched) and the migration is
    logged. When both hold data the new directory wins and the old one
    is left in place with a warning. A failed copy falls back to the
    old directory so the user is never stranded away from their
    database; the next run retries. Returns the directory to use.
    """
    if legacy_dir == new_dir or not _dir_has_data(legacy_dir):
        return new_dir
    if _dir_has_data(new_dir, ignore=legacy_dir):
        logger.warning(
            f"Both the current data directory {new_dir} and the legacy "
            f"doubled directory {legacy_dir} contain data; using "
            f"{new_dir}; {legacy_dir} is left in place untouched. "
            "Merge or remove it manually if it is stale."
        )
        return new_dir
    try:
        # Snapshot first: the legacy directory sits inside the new one,
        # so walking lazily could descend into copies being written.
        sources = sorted(legacy_dir.rglob("*"))
        new_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        copied = 0
        for source in sources:
            destination = new_dir / source.relative_to(legacy_dir)
            if source.is_dir() and not source.is_symlink():
                destination.mkdir(parents=True, exist_ok=True, mode=0o700)
            elif source.is_symlink():
                # Row 30: never follow legacy symlinks into the new
                # data dir (could copy arbitrary readable files in).
                logger.warning(
                    f"Skipping symlinked legacy data file {source} "
                    "during migration.")
            elif not destination.exists():
                destination.parent.mkdir(
                    parents=True, exist_ok=True, mode=0o700)
                shutil.copy2(source, destination, follow_symlinks=False)
                copied += 1
    except OSError as exc:
        logger.warning(
            f"Data directory migration from {legacy_dir} to {new_dir} "
            f"failed ({exc}); continuing with the legacy directory "
            f"{legacy_dir} so existing scan data stays reachable. "
            "The migration will be retried on the next run."
        )
        return legacy_dir
    logger.info(
        f"Migrated {copied} file(s) from the legacy doubled data "
        f"directory {legacy_dir} to {new_dir}; the old directory was "
        "left in place untouched and can be removed manually."
    )
    return new_dir


def _data_dir_rejection(path: Path) -> Optional[str]:
    """Row 7: why ``path`` must not hold scan data, or None if usable.

    POSIX only: a symlinked data directory or one owned by another
    user (pre-created on a shared host) is rejected, so scan data is
    never written into a location another local user controls.
    """
    if os.name == "nt":
        return None
    try:
        if path.is_symlink():
            return "it is a symbolic link"
        st = path.stat()
    except OSError:
        return None  # creation/writability checks report the real error
    getuid = getattr(os, "getuid", None)
    if getuid is not None and st.st_uid != getuid():
        return f"it is owned by uid {st.st_uid}, not uid {getuid()}"
    return None


def get_app_data_dir() -> Path:
    """Return the directory holding the scan database, log and backups.

    ``SECAPPLIANCE_DATA_DIR`` wins when set to a non-blank value: it is resolved
    (``~`` expanded, relative paths made absolute) and created, and an unusable
    value raises :class:`DataDirError` instead of falling back — an explicit
    choice must never be silently overridden.

    Without it, the platform directory is tried
    (~/.local/share/SecAppliance on Linux,
    ~/Library/Application Support/SecAppliance on macOS,
    %LOCALAPPDATA%\\SecAppliance on Windows — a single segment, via
    ``appauthor=False``; data in the old doubled
    %LOCALAPPDATA%\\SecAppliance\\SecAppliance directory is copied over
    once, never deleted, by :func:`_migrate_legacy_data_dir`), then
    ~/.secappliance, then a directory under the system temp directory.
    Each fallback is logged so the change of location is visible, and a
    directory that cannot be created is skipped rather than aborting
    the run.
    """
    global _data_dir_logged, _legacy_migration_cache
    configured = os.environ.get("SECAPPLIANCE_DATA_DIR")
    if configured and configured.strip():
        raw_target = Path(configured.strip()).expanduser()
        if os.name != "nt" and raw_target.is_symlink():
            raise DataDirError(raw_target, "it is a symbolic link")
        target = raw_target.resolve()
        try:
            # Keep scan data private to the owner. Windows ignores the mode bit.
            target.mkdir(parents=True, exist_ok=True, mode=0o700)
            probe = target / ".write_check"
            probe.write_text("", encoding="utf-8")
            probe.unlink()
        except OSError as exc:
            raise DataDirError(target, str(exc)) from exc
        rejection = _data_dir_rejection(target)
        if rejection:
            raise DataDirError(target, rejection)
        # DATA-01: an existing directory may predate the 0700 creation
        # mode (mkdir's mode is ignored when it already exists), so
        # validate/tighten it; failure warns, never aborts.
        ensure_private_dir(target)
        if not _data_dir_logged:
            logger.info(f"Using data directory from SECAPPLIANCE_DATA_DIR: {target}")
            _data_dir_logged = True
        return target

    candidates: List[Path] = []
    try:
        import platformdirs
        # DOC-01: appauthor=False keeps the Windows path single
        # (%LOCALAPPDATA%\SecAppliance); the default appauthor doubled
        # it. On Linux/macOS appauthor is ignored, so this is a no-op
        # there and the legacy path below equals the new one.
        platform_dir = Path(
            platformdirs.user_data_dir("SecAppliance", appauthor=False))
        legacy_dir = Path(platformdirs.user_data_dir("SecAppliance"))
        cache = _legacy_migration_cache
        if cache is not None and cache[:2] == (platform_dir, legacy_dir):
            platform_dir = cache[2]
        else:
            chosen = _migrate_legacy_data_dir(platform_dir, legacy_dir)
            _legacy_migration_cache = (platform_dir, legacy_dir, chosen)
            platform_dir = chosen
        candidates.append(platform_dir)
    except ImportError:
        # platformdirs is optional; without it the fallbacks below are used.
        pass
    except Exception as exc:
        # Row 28: a platformdirs/migration defect must be visible,
        # not silently indistinguishable from "not installed".
        logger.warning(
            f"platformdirs data directory unavailable ({exc}); "
            "using fallback data directories.")
    candidates.append(Path.home() / ".secappliance")
    # Row 7: temp fallback is created with mkdtemp below (unique,
    # owner-only), never the predictable shared SecAppliance path.
    candidates.append(None)  # type: ignore[list-item]

    for index, candidate in enumerate(candidates):
        if candidate is None:
            try:
                temp_root = Path(tempfile.gettempdir())
                temp_root.mkdir(parents=True, exist_ok=True)
                candidate = Path(tempfile.mkdtemp(
                    prefix="SecAppliance-", dir=str(temp_root)))
            except OSError as exc:
                logger.warning(f"Temporary data directory unavailable ({exc})")
                continue
            candidates[index] = candidate
        rejection = _data_dir_rejection(candidate)
        if rejection and candidate.exists():
            logger.warning(
                f"Data directory {candidate} rejected ({rejection}); "
                "trying the next fallback")
            continue
        try:
            # Keep scan data private to the owner. Windows ignores the mode bit.
            candidate.mkdir(parents=True, exist_ok=True, mode=0o700)
            # Creation can succeed on an existing but unwritable directory, so
            # prove writability before committing to this path.
            probe = candidate / ".write_check"
            probe.write_text("", encoding="utf-8")
            probe.unlink()
            ensure_private_dir(candidate)
            rejection = _data_dir_rejection(candidate)
            if rejection:
                raise OSError(rejection)
        except OSError as exc:
            logger.warning(f"Data directory {candidate} is not usable ({exc}); trying the next fallback")
            continue
        if index == len(candidates) - 1:
            logger.warning(
                f"Scan data will be stored in a temporary location: {candidate}. "
                "It may be cleared by the operating system."
            )
        elif index:
            logger.warning(f"Using fallback data directory: {candidate}")
        return candidate

    fallback = candidates[-1]
    logger.warning(f"No writable data directory found; using {fallback}")
    return fallback


def get_db_path() -> Path:
    """Get or create the database file path."""
    return get_app_data_dir() / "secappliance.db"


def get_log_path() -> Path:
    """Get the log file path."""
    return get_app_data_dir() / "secappliance.log"


def _version_callback(value: bool) -> None:
    """Print the version and exit before any required-option validation runs."""
    if value:
        typer.echo(f"SecAppliance {__version__}")
        raise typer.Exit()


def _is_ip_or_cidr(target: str) -> bool:
    """True when the target parses as an IP address or CIDR range."""
    import ipaddress

    try:
        ipaddress.ip_network(target, strict=False)
        return True
    except ValueError:
        return False


def _resolve_operator(value: Optional[str]) -> str:
    """Return the operator name recorded with the scan.

    Uses the explicit value when given, otherwise the OS user. Control
    characters are dropped, the result is stripped and capped at 64 characters.
    """
    if value is None:
        try:
            value = getpass.getuser()
        except Exception:
            value = "unknown"
    cleaned = "".join(ch for ch in str(value) if ch.isprintable()).strip()
    return cleaned[:64] or "unknown"


def parse_ports(port_string: str) -> List[int]:
    """Parse port string like '1-65535' or '80,443,8080' into list of ports."""
    ports_list = []
    for part in port_string.split(","):
        part = part.strip()
        if "-" in part:
            # Range format: start-end
            try:
                start, end = map(int, part.split("-"))
                if not (1 <= start <= end <= 65535):
                    raise ValueError("port range must be between 1 and 65535")
                ports_list.extend(range(start, end + 1))
            except ValueError:
                console.print(f"[red]Error: Invalid port range '{_esc(part)}'. Use format like '1-1024'.[/red]")
                raise typer.Exit(code=1) from None
        else:
            # Single port
            try:
                port = int(part)
                if not (1 <= port <= 65535):
                    raise ValueError("port must be between 1 and 65535")
                ports_list.append(port)
            except ValueError:
                console.print(f"[red]Error: Invalid port '{_esc(part)}'. Please provide an integer between 1 and 65535.[/red]")
                raise typer.Exit(code=1) from None
    # Row 9: deduplicated (operator order preserved), so workload
    # estimates and the scan itself never probe a port twice.
    return list(dict.fromkeys(ports_list))


#: Report formats --format accepts; "all" expands to every format.
OUTPUT_FORMATS = ("html", "json", "sarif")


def parse_output_format(value: str) -> List[str]:
    """Parse --format into the list of report formats to write.

    Raises:
        ValueError: For anything other than html/json/sarif/all (any case).
    """
    text = str(value).strip().lower() if value is not None else ""
    if text == "all":
        return list(OUTPUT_FORMATS)
    if text in OUTPUT_FORMATS:
        return [text]
    raise ValueError(
        f"invalid --format {value!r}: use html, json, sarif or all"
    )


def parse_fail_on(value: Optional[str]) -> Optional[str]:
    """Parse --fail-on into a normalized severity, or None when unset.

    Raises:
        ValueError: For anything other than critical/high/medium/low.
    """
    if value is None:
        return None
    text = str(value).strip().upper()
    if text in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
        return text
    raise ValueError(
        f"invalid --fail-on {value!r}: use critical, high, medium or low"
    )


def resolve_online_enabled(*, online: bool, offline: bool) -> bool:
    """Resolve the CVE mode: online enrichment is opt-in since v3.0.0.

    Default and explicit --offline both mean zero external CVE calls
    (no CIRCL, no KEV, no EPSS); only --online enables them.

    Raises:
        ValueError: If --online and --offline are combined.
    """
    if online and offline:
        raise ValueError(
            "--online and --offline cannot be combined: pass --online to "
            "enable online CVE/KEV/EPSS lookups, or neither (the default) "
            "for a fully offline scan"
        )
    return bool(online)


#: PERF-02: refuse absurd workloads unless the operator forces them.
MAX_WORKLOAD_ATTEMPTS = 10_000_000


#: Approx TLS handshakes per TLS web port: 1 certificate handshake +
#: 4 protocol probes (TLS 1.0-1.3) + 6 weak-cipher-group probes.
TLS_ATTEMPTS_PER_WEB_PORT = 11
#: Redirect hops followed per web fetch (WebScanner.MAX_REDIRECTS).
MAX_REDIRECT_HOPS = 5


def estimate_workload(hosts: int, ports: int, web_ports: int,
                      discovery_ports: int, rate: float, *,
                      credentialed: bool = False,
                      online: bool = False) -> dict:
    """Preflight workload estimate (PERF-01/02), pure arithmetic.

    An approximation, not an upper bound: it counts every request
    class the scan can make — port attempts, discovery probes, web
    fetches, redirect hops (up to 5 per fetch), TLS fan-out (approx
    11 handshakes per web port that speaks TLS: certificate + 4
    protocol + 6 cipher-group probes), credentialed collection (one
    connection per host) and online enrichment (approx one CIRCL
    lookup per host banner set + one per web Server header, plus the
    KEV and EPSS fetches). Real counts vary with what answers:
    closed ports skip web/TLS work, cached banners skip enrichment,
    and SSH/WinRM collection may exchange more than one connection.
    ``min_seconds_at_rate`` is the floor imposed by ``--rate`` (None
    when unlimited; concurrency/timeouts still bound the duration).
    """
    port_attempts = hosts * ports
    discovery_attempts = hosts * discovery_ports
    web_attempts = hosts * web_ports
    redirect_attempts = hosts * web_ports * MAX_REDIRECT_HOPS
    tls_attempts = hosts * web_ports * TLS_ATTEMPTS_PER_WEB_PORT
    credentialed_attempts = hosts if credentialed else 0
    enrichment_attempts = (
        hosts * (web_ports + 1) + 2 if online else 0)
    total = (port_attempts + discovery_attempts + web_attempts
             + redirect_attempts + tls_attempts + credentialed_attempts
             + enrichment_attempts)
    return {
        "hosts": hosts,
        "ports": ports,
        "port_attempts": port_attempts,
        "discovery_attempts": discovery_attempts,
        "web_attempts": web_attempts,
        "redirect_attempts": redirect_attempts,
        "tls_attempts": tls_attempts,
        "credentialed_attempts": credentialed_attempts,
        "enrichment_attempts": enrichment_attempts,
        "total_attempts": total,
        "min_seconds_at_rate": (total / rate) if rate and rate > 0 else None,
    }


async def _record_coverage(db, scan_id, *scanners):
    """Persist merged REL-01 counters; return the merged record.

    Never raises: coverage is reporting honesty, and a failure to store
    it must not mask the scan result (the report then says completeness
    is unknown).
    """
    merged = merge_coverage(
        *(getattr(scanner, "coverage", None) for scanner in scanners))
    try:
        await db.record_scan_coverage(scan_id, merged)
    except Exception as exc:
        logger.warning(f"Could not record scan coverage: {exc}")
    return merged


async def _store_limitations(db, scan_id, web_scanner, extra_notes=()) -> None:
    """Persist the checks the web scan could not run (never raises)."""
    notes = sorted(
        set(getattr(web_scanner, "limitations", None) or [])
        | set(extra_notes))
    try:
        await db.record_scan_notes(scan_id, notes)
    except Exception as exc:  # reporting aid only; must not mask the scan result
        logger.warning(f"Could not record scan limitations: {exc}")


async def _persist_cancelled(db, scan_id, network_scanner, web_scanner,
                             target: str, offline: bool) -> None:
    """Record a cancelled scan as far as it is known (never raises).

    Coverage and limitations gathered so far are persisted, the
    pinned resolved addresses and per-source enrichment status are
    recorded when known, and the status becomes ``cancelled`` —
    never left ``running`` and never upgraded to ``completed``. No
    report is generated after cancellation, so nothing implies the
    scan finished. Each write is shielded so a second Ctrl-C during
    cleanup cannot truncate the record halfway.
    """
    if scan_id is None:
        return
    scanners = [s for s in (network_scanner, web_scanner) if s is not None]
    try:
        await asyncio.shield(
            _record_coverage(db, scan_id, network_scanner, web_scanner))
    except Exception as exc:
        logger.warning(f"Could not record cancelled coverage: {exc}")
    notes = set()
    for scanner in scanners:
        notes.update(getattr(scanner, "limitations", None) or [])
    notes.add(
        "Scan cancelled by the operator before completion; results "
        "are incomplete and no report was generated for this scan.")
    if offline:
        notes.add(
            "Online CVE/KEV/EPSS sources were not queried "
            "(offline default); pass --online to enable them. "
            "Absence of online findings is not a clean result.")
    try:
        await asyncio.shield(
            _store_limitations(db, scan_id, web_scanner,
                               extra_notes=tuple(notes)))
    except Exception as exc:
        logger.warning(f"Could not record cancelled limitations: {exc}")
    resolved = getattr(network_scanner, "resolved_hostnames", {}) or {}
    if target in resolved and resolved[target]:
        try:
            await asyncio.shield(db.update_scan_scope(
                scan_id, {"resolved_addresses": list(resolved[target])}))
        except Exception as exc:
            logger.warning(f"Could not record resolved addresses: {exc}")
    for scanner in scanners:
        stats = getattr(scanner, "lookup_stats", None) or {}
        status = dict(stats.get("source_status") or {})
        if offline:
            status = {"circl": "disabled", "kev": "disabled",
                      "epss": "disabled"}
        if status:
            try:
                await asyncio.shield(
                    db.record_enrichment_status(scan_id, status))
            except Exception as exc:
                logger.warning(
                    f"Could not record enrichment status: {exc}")
    try:
        await asyncio.shield(db.update_scan_status(scan_id, "cancelled"))
    except Exception as exc:
        logger.warning(f"Could not mark scan {scan_id} cancelled: {exc}")


@app.command()
def scan(
    target: str = typer.Option(
        ..., "--target", "-t", help="Target IP address or CIDR range (e.g., '192.168.1.0/24' or '10.0.0.1')"
    ),
    output_dir: Path = typer.Option(
        Path("reports"), "--output-dir", "-o", help="Output directory path for saving generated reports."
    ),
    web_ports: str = typer.Option(
        "80,443,8080,8443", "--web-ports", "-w", help="Comma-separated list of web ports to scan"
    ),
    ports: str = typer.Option(
        "1-1024", "--ports", "-p", help="Port range to scan (e.g., '1-65535', '1-1024', or '80,443,8080')"
    ),
    username: Optional[str] = typer.Option(
        None, "--username", "-u", help="Remote SSH/WinRM username"
    ),
    version: bool = typer.Option(
        False, "--version", callback=_version_callback, is_eager=True,
        help="Show the SecAppliance version and exit."
    ),
    auth_type: AuthType = typer.Option(
        AuthType.winrm, "--auth-type", "-a", help="Authentication protocol to use for deep collection."
    ),
    ssh_key: Optional[Path] = typer.Option(
        None, "--ssh-key", "--key-file",
        help="SSH private key file for credentialed collection (requires -u and -a ssh). "
             "SECAPPLIANCE_PASSWORD, if set, is used as the key passphrase; no password prompt."
    ),
    verbose: bool = typer.Option(
        False, "--verbose", "-v", help="Enable detailed debug logging"
    ),
    accept_unknown_hosts: bool = typer.Option(
        False, "--accept-unknown-hosts", help="Automatically accept unknown SSH host keys (insecure)."
    ),
    accept_invalid_certs: bool = typer.Option(
        False, "--accept-invalid-certs", help="Skip TLS certificate validation for WinRM and web checks (insecure)."
    ),
    force: bool = typer.Option(
        False, "--force", help="Allow scanning ranges larger than 65,536 addresses (an IPv4 /16; hosts are streamed, not materialized) and workloads above 10,000,000 connection attempts."
    ),
    allow_insecure_winrm_http: bool = typer.Option(
        False, "--allow-insecure-winrm-http", help="Allow WinRM over plaintext HTTP on port 5985 (NTLM credentials are sent unencrypted). WinRM uses HTTPS on port 5986 by default."
    ),
    online: bool = typer.Option(
        False, "--online", help="Enable online CVE lookups (CIRCL) and KEV/EPSS enrichment. Vendor/product identifiers leave the machine (version matched locally). Off by default since v3.0.0: a default scan makes zero external calls."
    ),
    offline: bool = typer.Option(
        False, "--offline", help="Explicit offline mode (the default since v3.0.0): no online CVE lookups, local signature database only. Cannot be combined with --online."
    ),
    no_discovery: bool = typer.Option(
        False, "--no-discovery", help="Store every address in the target range, even ones that do not answer. Restores the previous behaviour."
    ),
    discovery_timeout: float = typer.Option(
        2.0, "--discovery-timeout", help="Seconds to wait for a host to answer during discovery (must be greater than 0)."
    ),
    discovery_ports: Optional[str] = typer.Option(
        None, "--discovery-ports", help="Extra ports probed to decide whether a range host is alive (e.g. '2222,8080'). Added to the defaults (22,80,443,445,3389); requested web ports are always probed too. Non-answering does not prove a host is dead."
    ),
    creds_all_hosts: bool = typer.Option(
        False, "--creds-all-hosts", help="Send credentials to every alive host that exposes the auth service. Required with -u when the target is a range or a hostname resolving to more than one address."
    ),
    exclude: List[str] = typer.Option(
        [], "--exclude", help="Address or CIDR to leave out of the scan. Repeatable."
    ),
    max_hosts: int = typer.Option(
        0, "--max-hosts", help="Refuse to scan when the target expands to more than this many hosts (0 = unlimited)."
    ),
    i_have_authorization: bool = typer.Option(
        False, "--i-have-authorization", help="Attest that you are authorised to scan this target. This is recorded in the report as an attestation; it is not a technical block."
    ),
    rate: float = typer.Option(
        0.0, "--rate", help="Maximum new outbound connection attempts per second across the whole run, including online enrichment requests (CIRCL/KEV/EPSS) and credentialed collection. Counts connection attempts, not packets. 0 (default) = unlimited rate; --concurrency and timeouts still bound the run."
    ),
    concurrency: int = typer.Option(
        200, "--concurrency", help="Maximum concurrent port-scan connections (default 200). Clamped to the process file-descriptor budget where the platform exposes one."
    ),
    operator: Optional[str] = typer.Option(
        None, "--operator", help="Name recorded in the report as the person who ran the scan. Defaults to the OS user."
    ),
    output_format: str = typer.Option(
        "html", "--format", help="Report format: html, json, sarif or all."
    ),
    dns_timeout: float = typer.Option(
        2.0, "--dns-timeout", help="Seconds to wait for one DNS lookup, forward (hostname pinning, redirect scope checks, CLI pre-resolution) or reverse. Must be greater than 0."
    ),
    fail_on: Optional[str] = typer.Option(
        None, "--fail-on", help="Exit with code 2 after writing reports if any finding is at or above this severity: critical, high, medium or low. Includes high-confidence online CVE matches; low-confidence product-only matches never gate."
    ),
):
    """
    Scan a target network for vulnerabilities.

    The password is never accepted as an argument: it is read from the
    SECAPPLIANCE_PASSWORD environment variable, or prompted for without echo when
    that variable is unset.
    """
    # Configure the logger's level first: this touches no filesystem.
    log_level = logging.DEBUG if verbose else logging.INFO
    logger.setLevel(log_level)
    for handler in logger.handlers:
        handler.setLevel(log_level)

    # Output format and fail-on threshold, validated before any filesystem
    # access like every other argument.
    try:
        report_formats = parse_output_format(output_format)
        fail_on_severity = parse_fail_on(fail_on)
        online_enabled = resolve_online_enabled(online=online, offline=offline)
    except ValueError as exc:
        console.print(f"[red]Error: {_esc(exc)}[/red]")
        raise typer.Exit(code=1) from None
    # Effective mode for every downstream consumer: offline unless --online.
    offline = not online_enabled

    # Parse web ports. parse_ports prints a specific message and raises
    # typer.Exit itself, so this must not be wrapped: catching it here printed a
    # second, generic error after the real one.
    web_ports_list = parse_ports(web_ports)
    # NET-01: effective discovery set = defaults + operator ports +
    # requested web ports (union, order-preserving).
    extra_discovery = parse_ports(discovery_ports) if discovery_ports else []
    effective_discovery_ports = list(dict.fromkeys(
        list(DISCOVERY_PORTS) + extra_discovery + web_ports_list))

    # Parse port ranges. typer.Exit subclasses RuntimeError, so it has to be
    # re-raised ahead of the generic handler; otherwise the specific message was
    # followed by an empty "Error parsing ports:".
    try:
        ports_list = parse_ports(ports)
    except typer.Exit:
        raise
    except Exception as e:
        console.print(f"[red]Error parsing ports: {_esc(e)}[/red]")
        raise typer.Exit(code=1) from None

    if not ports_list:
        console.print("[red]Error: No ports specified for scanning.[/red]")
        raise typer.Exit(code=1)

    # Validate the discovery timeout here, with the other argument checks and
    # before any filesystem access.
    if discovery_timeout <= 0:
        console.print("[red]Error: --discovery-timeout must be greater than 0.[/red]")
        raise typer.Exit(code=1)

    if dns_timeout <= 0:
        console.print("[red]Error: --dns-timeout must be greater than 0.[/red]")
        raise typer.Exit(code=1)

    # Scope validation, in order, all before any filesystem access or prompt.
    if max_hosts < 0:
        console.print("[red]Error: --max-hosts must be 0 (unlimited) or greater.[/red]")
        raise typer.Exit(code=1)

    if rate < 0:
        console.print("[red]Error: --rate must be 0 (unlimited) or greater.[/red]")
        raise typer.Exit(code=1)

    if concurrency < 1:
        console.print("[red]Error: --concurrency must be 1 or greater.[/red]")
        raise typer.Exit(code=1)

    # One limiter for the whole run; None means no pacing and no per-attempt cost.
    rate_limiter = make_limiter(rate)

    try:
        exclude_networks = parse_excludes(exclude)
    except ValueError as exc:
        console.print(f"[red]Error: {_esc(exc)}[/red]")
        raise typer.Exit(code=1) from None

    if not i_have_authorization and not is_internal_target(target):
        console.print(
            "[red]Error: target is outside internal ranges. Pass "
            "--i-have-authorization to attest that you are authorised to scan it.[/red]"
        )
        raise typer.Exit(code=1)

    # Credentials for a range go to every host that looks like it runs the auth
    # service, so require an explicit opt-in. This looks at the target BEFORE
    # excludes are applied: an exclusion must never widen credential use.
    if username and not creds_all_hosts and is_multi_host(target):
        console.print(
            "[red]Error: credentials would be sent to every host in the range. "
            "Pass --creds-all-hosts to confirm.[/red]"
        )
        raise typer.Exit(code=1)

    # SSH key auth, validated with the other arguments before any
    # filesystem access or prompt. The key path is not a secret; its
    # contents are never read here, logged, or stored.
    if ssh_key is not None:
        if not username:
            console.print("[red]Error: --ssh-key requires --username.[/red]")
            raise typer.Exit(code=1)
        if auth_type is not AuthType.ssh:
            console.print("[red]Error: --ssh-key is only valid with --auth-type ssh.[/red]")
            raise typer.Exit(code=1)
        if not ssh_key.is_file() or not os.access(ssh_key, os.R_OK):
            console.print(f"[red]Error: --ssh-key file is not a readable file: {_esc(ssh_key)}[/red]")
            raise typer.Exit(code=1)
        if os.name != "nt":
            try:
                key_mode = ssh_key.stat().st_mode & 0o777
            except OSError:
                key_mode = 0
            if key_mode & 0o077:
                console.print(
                    f"[yellow]Warning: ssh-key file permissions are "
                    f"{key_mode:04o}; other local users may read the "
                    "private key. chmod 600 is recommended.[/yellow]")

    if not is_multi_host(target) and is_excluded(target, exclude_networks):
        console.print("[red]Error: target is excluded.[/red]")
        raise typer.Exit(code=1)

    # SEC-02: when exclusions, a host cap, or credentials apply to a
    # hostname target, resolve it now (once) so validation sees the real
    # addresses; the same pinned answer is handed to the scanner, so DNS
    # cannot change the scope between validation and scanning. With
    # credentials this is what makes --creds-all-hosts enforceable
    # against the final resolved set: a hostname resolving to several
    # addresses needs the opt-in even though the string looks single.
    resolved_targets = None
    resolved_addresses: List[str] = []
    dropped_addresses: List[str] = []
    if (exclude_networks or max_hosts > 0 or username) \
            and not _is_ip_or_cidr(target):
        try:
            # NET-01: bounded and non-blocking (wait_for + daemon
            # thread); a hung resolver cannot stall startup.
            resolved = asyncio.run(
                resolve_hostname_addresses_async(target, timeout=dns_timeout))
        except (TimeoutError, OSError) as exc:
            console.print(
                f"[red]Error: could not resolve target '{_esc(target)}' to apply "
                f"scope controls: "
                f"{_esc(dns_failure_reason(exc, timeout=dns_timeout))}[/red]"
            )
            raise typer.Exit(code=1) from None
        if not resolved:
            console.print(
                f"[red]Error: target '{_esc(target)}' resolved to no address "
                "records; nothing to scan.[/red]"
            )
            raise typer.Exit(code=1)
        allowed, dropped_addresses = filter_excluded_addresses(
            resolved, exclude_networks)
        if not allowed:
            console.print(
                f"[red]Error: target '{_esc(target)}' resolves only to excluded "
                f"address(es): {_esc(', '.join(resolved) or 'none')}.[/red]"
            )
            raise typer.Exit(code=1)
        if username and not creds_all_hosts and len(allowed) > 1:
            console.print(
                f"[red]Error: target '{_esc(target)}' resolves to "
                f"{_esc(len(allowed))} addresses ({_esc(', '.join(allowed))}), so "
                "credentials would be sent to every host. Pass "
                "--creds-all-hosts to confirm.[/red]"
            )
            raise typer.Exit(code=1)
        if max_hosts > 0 and len(allowed) > max_hosts:
            console.print(
                f"[red]Error: target expands to more than {_esc(max_hosts)} hosts. "
                "Narrow the target, add --exclude, or raise --max-hosts.[/red]"
            )
            raise typer.Exit(code=1)
        resolved_targets = {target: allowed}
        resolved_addresses = allowed

    if max_hosts > 0 and resolved_targets is None:
        counted = count_hosts(target, exclude_networks, max_hosts)
        if counted > max_hosts:
            console.print(
                f"[red]Error: target expands to more than {_esc(max_hosts)} hosts. "
                "Narrow the target, add --exclude, or raise --max-hosts.[/red]"
            )
            raise typer.Exit(code=1)

    # PERF-02: preflight workload estimate, printed always, before any
    # filesystem access or prompt. Host counting is range arithmetic
    # (capped), never enumeration; an unresolved hostname counts as 1.
    discovery_count = (
        len(effective_discovery_ports)
        if not no_discovery and is_multi_host(target) else 0)
    per_host_attempts = estimate_workload(
        hosts=1, ports=len(ports_list), web_ports=len(web_ports_list),
        discovery_ports=discovery_count, rate=0,
        credentialed=bool(username), online=online_enabled,
    )["total_attempts"]
    host_cap = MAX_WORKLOAD_ATTEMPTS // max(1, per_host_attempts) + 1
    if resolved_targets is not None:
        estimated_hosts = len(resolved_addresses)
    else:
        estimated_hosts = count_hosts(target, exclude_networks, host_cap)
    estimate = estimate_workload(
        hosts=estimated_hosts,
        ports=len(ports_list),
        web_ports=len(web_ports_list),
        discovery_ports=discovery_count,
        rate=rate,
        credentialed=bool(username),
        online=online_enabled,
    )
    rate_note = (
        f"; at --rate {rate:g}/s that is at least "
        f"{estimate['min_seconds_at_rate']:,.0f}s"
        if estimate["min_seconds_at_rate"] is not None else "")
    console.print(
        f"[cyan]Workload estimate (approximate, not an upper bound): "
        f"{_esc(format(estimate['hosts'], ','))} host(s) x "
        f"{_esc(format(estimate['ports'], ','))} port(s) = "
        f"{_esc(format(estimate['port_attempts'], ','))} port attempts"
        f" (+{_esc(format(estimate['discovery_attempts'], ','))} discovery, "
        f"+{_esc(format(estimate['web_attempts'], ','))} web, "
        f"+{_esc(format(estimate['redirect_attempts'], ','))} redirect hops, "
        f"+{_esc(format(estimate['tls_attempts'], ','))} TLS probes, "
        f"+{_esc(format(estimate['credentialed_attempts'], ','))} credentialed, "
        f"+{_esc(format(estimate['enrichment_attempts'], ','))} enrichment; "
        f"{_esc(format(estimate['total_attempts'], ','))} total){_esc(rate_note)}.[/cyan]"
    )
    if estimate["total_attempts"] > MAX_WORKLOAD_ATTEMPTS and not force:
        console.print(
            f"[red]Error: estimated workload (approximate, including "
            f"TLS/redirect/credentialed/enrichment attempts) exceeds "
            f"{_esc(format(MAX_WORKLOAD_ATTEMPTS, ','))} connection attempts. Narrow the "
            "target/ports, or pass --force to run it anyway.[/red]"
        )
        raise typer.Exit(code=1)

    # Credentials never come from the command line: a --password flag would leak
    # the secret into the process list and shell history. Read the environment
    # variable first, otherwise prompt without echo.
    credentials = None
    if username and ssh_key is not None:
        if os.environ.get("SECAPPLIANCE_PASSWORD"):
            console.print(
                "[yellow]Warning: key passphrase taken from "
                "SECAPPLIANCE_PASSWORD, which is visible in the process "
                "environment.[/yellow]")
        # Key auth: no prompt. The env var, when set, is the key
        # passphrase — stored in its own field (SEC-03), never as the
        # login password, so it cannot be offered as password auth.
        credentials = {
            "username": username,
            "password": None,
            "passphrase": os.environ.get("SECAPPLIANCE_PASSWORD") or None,
            "auth_type": auth_type.value,
            "key_file": str(ssh_key),
        }
    elif username:
        resolved_password = os.environ.get("SECAPPLIANCE_PASSWORD")
        if resolved_password:
            console.print(
                "[yellow]Warning: password taken from SECAPPLIANCE_PASSWORD, "
                "which is visible in the process environment. Prefer the "
                "no-echo prompt (unset the variable) where possible.[/yellow]"
            )
        if not resolved_password:
            try:
                resolved_password = typer.prompt(f"Password for {username}@{target}", hide_input=True)
            except KeyboardInterrupt:
                console.print("\n[yellow]Cancelled by user; no scan was started.[/yellow]")
                raise typer.Exit(code=130) from None
            # click.Abort (older typer) or typer.Abort (current) means EOF.
            except (EOFError, click.Abort, typer.Abort):
                console.print("[red]Error: No password provided. Set SECAPPLIANCE_PASSWORD or enter one at the prompt.[/red]")
                raise typer.Exit(code=1) from None
        if not resolved_password:
            console.print("[red]Error: No password provided. Set SECAPPLIANCE_PASSWORD or enter one at the prompt.[/red]")
            raise typer.Exit(code=1)
        credentials = {
            "username": username,
            "password": resolved_password,
            "passphrase": None,
            "auth_type": auth_type.value,
            "key_file": None,
        }

    # Only now that every argument has been validated do we touch the
    # filesystem: open the log file, create the output directory and scan.
    try:
        attach_file_handler(logger, get_log_path())
    except DataDirError as exc:
        # An explicitly chosen data directory that is unusable is an error, not
        # something to silently replace with another location.
        console.print(
            f"[red]Error: SECAPPLIANCE_DATA_DIR is not usable: "
            f"{_esc(exc.path)} ({_esc(exc.reason)}).[/red]"
        )
        raise typer.Exit(code=1) from None

    operator_name = _resolve_operator(operator)
    scope_dict = build_scope(
        target=target,
        exclude=exclude,
        max_hosts=max_hosts,
        rate=rate,
        discovery=not no_discovery,
        discovery_timeout=discovery_timeout,
        offline=offline,
        credentialed=credentials is not None,
        auth_type=credentials["auth_type"] if credentials else None,
        creds_all_hosts=creds_all_hosts,
        authorized=i_have_authorization,
        web_ports=web_ports_list,
        ports_count=len(ports_list),
        ports=ports_list,
        force=force,
        dns_timeout=dns_timeout,
        allow_insecure_winrm_http=allow_insecure_winrm_http,
        accept_invalid_certs=accept_invalid_certs,
        accept_unknown_hosts=accept_unknown_hosts,
        resolved_addresses=resolved_addresses,
        discovery_ports=effective_discovery_ports,
    )

    # Ensure output directory exists. A failure here is a runtime
    # error (exit 1, clean message), never a traceback (API-01).
    try:
        existed = output_dir.exists()
        output_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        if existed and os.name != "nt":
            out_mode = output_dir.stat().st_mode & 0o777
            if out_mode & 0o077:
                # Row 30: reports are sensitive, but an existing
                # output dir may be intentionally shared — warn,
                # never force-tighten the operator's directory.
                console.print(
                    f"[yellow]Warning: output directory permissions "
                    f"are {out_mode:04o}; other local users may read "
                    "the reports written there.[/yellow]")
    except OSError as exc:
        console.print(
            f"[red]Error: cannot create output directory "
            f"{_esc(output_dir)}: {_esc(exc)}[/red]")
        raise typer.Exit(code=1) from None

    # Run the scan
    async def run_scan():
        db_path = get_db_path()
        db = DatabaseManager(str(db_path))
        await db.connect()
        await db.initialize_tables()

        scan_id = None
        network_scanner = None
        web_scanner = None
        try:
            # Create scan record
            scan_id = await db.create_scan(
                target, cve_mode="offline" if offline else "online",
                operator=operator_name, scope=scope_dict,
            )
            console.print(f"[green]Scan started with ID: {_esc(scan_id)}[/green]")
            if offline:
                console.print("[cyan]Offline mode (default): no external calls; local signatures only. Pass --online for CIRCL/KEV/EPSS enrichment.[/cyan]")
            else:
                console.print("[yellow]Online mode: vendor/product identifiers will be sent to CIRCL, matched CVE IDs to FIRST EPSS, and the CISA KEV catalog downloaded.[/yellow]")

            # Network scan and connection collection
            console.print("[cyan]Starting network scan and connection collection...[/cyan]")
            network_scanner = NetworkScanner(
                db,
                max_concurrent=concurrency,
                timeout=3.0,
                verbose=verbose,
                accept_unknown_hosts=accept_unknown_hosts,
                accept_invalid_certs=accept_invalid_certs,
                force=force,
                allow_insecure_winrm_http=allow_insecure_winrm_http,
                offline=offline,
                discovery=not no_discovery,
                discovery_ports=tuple(effective_discovery_ports),
                web_ports=web_ports_list,
                discovery_timeout=discovery_timeout,
                dns_timeout=dns_timeout,
                creds_all_hosts=creds_all_hosts,
                exclude=exclude_networks,
                rate_limiter=rate_limiter,
                resolved_targets=resolved_targets,
            )
            if dropped_addresses and hasattr(network_scanner, "limitations"):
                network_scanner.limitations.add(
                    f"Excluded resolved address(es) for '{target}' were not "
                    f"contacted: {', '.join(dropped_addresses)}."
                )
            await network_scanner.scan_targets([target], scan_id, ports_list, credentials)

            # SCOPE-01: always record the pinned addresses for a
            # hostname target, from the scanner's own resolution —
            # not only when the CLI pre-resolved for scope controls.
            pinned = getattr(
                network_scanner, "resolved_hostnames", {}) or {}
            if target in pinned and pinned[target]:
                try:
                    await db.update_scan_scope(scan_id, {
                        "resolved_addresses": list(pinned[target])})
                except Exception as exc:
                    logger.warning(
                        f"Could not record resolved addresses: {exc}")

            # Web scan. Redirects may only stay inside the authorized scope
            # (SEC-01): the original target plus any pinned addresses.
            console.print("[cyan]Starting web scan...[/cyan]")
            authorized = [target] + [
                address
                for addresses in getattr(
                    network_scanner, "resolved_hostnames", {}).values()
                for address in addresses
            ]
            async with WebScanner(
                db, accept_invalid_certs=accept_invalid_certs, offline=offline,
                rate_limiter=rate_limiter, exclude=exclude_networks,
                authorized_targets=authorized, dns_timeout=dns_timeout,
                # FIND-03: the address set approved per hostname at
                # resolution time; redirect answers must stay inside it.
                authorized_hostname_addresses=getattr(
                    network_scanner, "resolved_hostnames", None),
            ) as web_scanner:
                try:
                    await web_scanner.scan_targets(
                        [target], ports=web_ports_list, scan_id=scan_id,
                        scanned_ports=set(ports_list),
                    )
                finally:
                    # Recorded even when the scan fails part-way, so the report
                    # never implies a skipped check passed.
                    coverage = await _record_coverage(
                        db, scan_id, network_scanner, web_scanner)
                    await _store_limitations(
                        db, scan_id, web_scanner,
                        extra_notes=tuple(
                            getattr(network_scanner, "limitations", ())) + ((
                            "Online CVE/KEV/EPSS sources were not queried "
                            "(offline default); pass --online to enable them. "
                            "Absence of online findings is not a clean result.",
                        ) if offline else ()),
                    )

            # REL-01: any failed host/web/collection/signature check
            # makes the scan "partial", never unconditional "completed".
            # Marked before report generation so duration is scan time.
            status = scan_status_for_coverage(coverage)
            await db.update_scan_status(scan_id, status)
            if status == "partial":
                console.print(
                    "[yellow]Scan partial: some checks failed; see "
                    "Scan Limitations and coverage in the report.[/yellow]"
                )

            # Generate report(s) in the requested format(s)
            console.print("[cyan]Generating report...[/cyan]")
            report_generator = HTMLReportGenerator(db, reports_dir=str(output_dir))
            result = await report_generator.generate_reports(
                scan_id, report_formats, tool_version=__version__
            )
            for fmt, report_path in result["paths"].items():
                console.print(f"[green]{_esc(fmt.upper())} report generated: {_esc(report_path)}[/green]")
            # Gate counts, not a materialized findings list (PERF-02).
            return result["gate_counts"]

        except (asyncio.CancelledError, KeyboardInterrupt):
            # Cancellation is not a failure and never a completion:
            # persist what is known, mark cancelled, generate no
            # report, and let the outer handler exit 130.
            await _persist_cancelled(
                db, scan_id, network_scanner, web_scanner, target, offline)
            raise
        except Exception:
            # Record the failure; the outer handler prints the single
            # clean error line and exits 1 (API-01). The traceback is
            # shown there only under --verbose.
            if scan_id is not None:
                await db.update_scan_status(scan_id, "failed")
            raise
        finally:
            await db.close()

    # Run the async function. Exit-code contract (API-01, documented
    # in the README): 0 success, 1 runtime/validation error, 2 the
    # --fail-on gate met or a CLI usage (argument-parser) error,
    # 130 cancelled.
    try:
        gate_counts = asyncio.run(run_scan())
    except (KeyboardInterrupt, asyncio.CancelledError):
        console.print(
            "\n[yellow]Scan cancelled by user. The scan is recorded "
            "as cancelled with the coverage gathered so far; no "
            "report was generated.[/yellow]")
        sys.exit(130)
    except DataDirError as exc:
        console.print(
            f"[red]Error: SECAPPLIANCE_DATA_DIR is not usable: "
            f"{_esc(exc.path)} ({_esc(exc.reason)}).[/red]")
        sys.exit(1)
    except Exception as exc:
        # Runtime failure: one clean error line and exit 1, with no
        # traceback unless --verbose (debug logging) was requested.
        if verbose:
            logger.exception("Scan failed")
        console.print(f"[red]Error: {_esc(exc or type(exc).__name__)}[/red]")
        sys.exit(1)

    # --fail-on: reports are already written; exit 2 when a finding
    # meets the threshold, so CI can tell "scan ran and found
    # problems" from exit 1 "scan could not run". Exit 2 is shared
    # with CLI usage errors from the argument parser (documented
    # collision, kept for compatibility).
    if fail_on_severity:
        matched = gate_count_at_or_above(gate_counts or {}, fail_on_severity)
        if matched:
            console.print(
                f"[red]{_esc(matched)} finding(s) at or above "
                f"{_esc(fail_on_severity)} (--fail-on {_esc(fail_on_severity.lower())})[/red]"
            )
            sys.exit(2)


if __name__ == "__main__":
    app()
