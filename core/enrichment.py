"""KEV + EPSS enrichment for online CVE findings (online mode only).

- CISA Known Exploited Vulnerabilities catalog: is this CVE known to be
  exploited in the wild, and since when?
- FIRST EPSS: probability of exploitation in the next 30 days.

Both are fetched at most once per cache TTL (7 days, like the CIRCL
cache) into the data directory. Every failure degrades to ``None``
(unknown) — enrichment never invents a value and never fails a scan.
This module is only called from the online lookup path; ``--offline``
never reaches it.

ENRICH-01: concurrent cache misses are single-flighted (one external
request per source/CVE set, however many hosts ask at once), every
actual fetch acquires the shared ``--rate`` limiter, and the
per-source outcome (``ok``/``unavailable``) is recorded into the
caller's ``source_status`` dict so the report can state which source
produced — or failed to produce — the enrichment.
"""

import asyncio
import json
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from utils.fs_permissions import atomic_write_text
from utils.logger import logger
from utils.single_flight import single_flight

KEV_URL = ("https://www.cisa.gov/sites/default/files/feeds/"
           "known_exploited_vulnerabilities.json")
EPSS_URL = "https://api.first.org/data/v1/epss"
TIMEOUT = 10.0
CACHE_TTL_SECONDS = 7 * 24 * 3600

#: Per-source status values recorded for the report (ENRICH-01).
SOURCE_OK = "ok"
SOURCE_UNAVAILABLE = "unavailable"
SOURCE_DISABLED = "disabled"


def merge_source_status(target: Dict[str, str],
                        updates: Dict[str, str]) -> Dict[str, str]:
    """Merge per-source statuses, keeping the worst outcome per source.

    ``unavailable`` beats ``ok`` beats ``disabled``: one failed fetch
    means the source did not fully produce the report's data, even if
    another call succeeded.
    """
    rank = {SOURCE_DISABLED: 0, SOURCE_OK: 1, SOURCE_UNAVAILABLE: 2}
    for source, status in (updates or {}).items():
        if status not in rank:
            continue
        current = target.get(source)
        if current is None or rank[status] > rank.get(current, -1):
            target[source] = status
    return target


async def _fetch_json(session: Any, url: str, params: Any = None) -> Any:
    async with session.get(url, params=params) as response:
        if response.status != 200:
            logger.warning(f"Enrichment fetch {url} returned HTTP {response.status}")
            return None
        return await response.json(content_type=None)


def _read_cache(cache_dir: Any, name: str) -> Any:
    if not cache_dir:
        return None
    path = Path(cache_dir) / name
    try:
        if time.time() - path.stat().st_mtime > CACHE_TTL_SECONDS:
            return None
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return None


def _write_cache(cache_dir: Any, name: str, payload: Any) -> None:
    if not cache_dir:
        return
    try:
        path = Path(cache_dir) / name
        # Atomic + owner-only (DATA-01): a torn cache must not be read
        # back as authoritative enrichment.
        atomic_write_text(path, json.dumps(payload))
    except Exception as exc:
        logger.debug(f"Could not write enrichment cache {name}: {exc}")


async def _kev_catalog_once(
        session: Any, cache_dir: Any,
        rate_limiter: Any) -> Tuple[Optional[Dict[str, Any]], str]:
    """Fetch (or read cached) KEV catalog; return (catalog, status)."""
    cached = _read_cache(cache_dir, "kev_cache.json")
    if isinstance(cached, dict):
        return cached, SOURCE_OK
    try:
        if rate_limiter is not None:
            await rate_limiter.acquire()
        payload = await asyncio.wait_for(_fetch_json(session, KEV_URL), TIMEOUT)
    except asyncio.CancelledError:
        raise
    except Exception as exc:
        logger.warning(f"KEV catalog fetch failed: {exc}")
        return None, SOURCE_UNAVAILABLE
    if not isinstance(payload, dict):
        return None, SOURCE_UNAVAILABLE
    catalog = {}
    for entry in payload.get("vulnerabilities") or []:
        if isinstance(entry, dict) and entry.get("cveID"):
            catalog[entry["cveID"]] = entry.get("dateAdded")
    _write_cache(cache_dir, "kev_cache.json", catalog)
    return catalog, SOURCE_OK


async def _kev_catalog(session: Any, cache_dir: Any,
                       rate_limiter: Any = None,
                       source_status: Optional[Dict[str, str]] = None
                       ) -> Optional[Dict[str, Any]]:
    """Return {cve_id: date_added} or None when the catalog is unavailable.

    Concurrent misses share one fetch (single-flight keyed by cache
    directory); every caller records the shared outcome.
    """
    catalog, status = await single_flight(
        ("kev", str(cache_dir) if cache_dir else ""),
        lambda: _kev_catalog_once(session, cache_dir, rate_limiter),
    )
    if source_status is not None:
        merge_source_status(source_status, {"kev": status})
    return catalog


async def _epss_scores_once(
        session: Any, cve_ids: List[str], cache_dir: Any,
        rate_limiter: Any) -> Tuple[Dict[str, Dict[str, Any]], str]:
    """Fetch (or read cached) EPSS scores; return (scores, status)."""
    cached = _read_cache(cache_dir, "epss_cache.json")
    scores = dict(cached) if isinstance(cached, dict) else {}
    wanted = [c for c in cve_ids if c not in scores]
    if not wanted:
        return scores, SOURCE_OK
    try:
        if rate_limiter is not None:
            await rate_limiter.acquire()
        payload = await asyncio.wait_for(
            _fetch_json(session, EPSS_URL, params={"cve": ",".join(wanted)}),
            TIMEOUT,
        )
    except asyncio.CancelledError:
        raise
    except Exception as exc:
        logger.warning(f"EPSS fetch failed: {exc}")
        return scores, SOURCE_UNAVAILABLE
    if not isinstance(payload, dict):
        return scores, SOURCE_UNAVAILABLE
    for entry in payload.get("data") or []:
        if not isinstance(entry, dict) or not entry.get("cve"):
            continue
        try:
            scores[entry["cve"]] = {
                "epss_score": float(entry["epss"]),
                "epss_percentile": float(entry["percentile"]),
            }
        except (KeyError, TypeError, ValueError):
            continue
    _write_cache(cache_dir, "epss_cache.json", scores)
    return scores, SOURCE_OK


async def _epss_scores(session: Any, cve_ids: List[str], cache_dir: Any,
                       rate_limiter: Any = None,
                       source_status: Optional[Dict[str, str]] = None
                       ) -> Dict[str, Dict[str, Any]]:
    """Return {cve_id: {epss_score, epss_percentile}}; missing = unknown.

    Concurrent requests for the same CVE set share one fetch.
    """
    key = ("epss", str(cache_dir) if cache_dir else "",
           tuple(sorted(set(cve_ids))))
    scores, status = await single_flight(
        key,
        lambda: _epss_scores_once(session, cve_ids, cache_dir, rate_limiter),
    )
    if source_status is not None:
        merge_source_status(source_status, {"epss": status})
    return scores


async def enrich_findings(session: Any, findings: List[Dict[str, Any]],
                          cache_dir: Any = None, rate_limiter: Any = None,
                          source_status: Optional[Dict[str, str]] = None
                          ) -> List[Dict[str, Any]]:
    """Add kev/kev_date_added/epss_score/epss_percentile to findings.

    Unknown stays None: kev is True/False only when the catalog was
    actually obtained; EPSS is a float only when FIRST returned one.
    ``source_status``, when given, gains ``kev``/``epss`` outcomes
    (``ok``/``unavailable``); ``rate_limiter`` paces actual fetches
    (cache hits make no request and acquire nothing).
    """
    if not findings:
        return findings
    cve_ids = [f["cve_id"] for f in findings if f.get("cve_id")]
    catalog = await _kev_catalog(session, cache_dir, rate_limiter,
                                 source_status)
    scores = await _epss_scores(session, cve_ids, cache_dir, rate_limiter,
                                source_status)
    for finding in findings:
        cve_id = finding.get("cve_id")
        if catalog is None:
            finding.setdefault("kev", None)
            finding.setdefault("kev_date_added", None)
        else:
            finding["kev"] = cve_id in catalog if cve_id else None
            finding["kev_date_added"] = catalog.get(cve_id) if cve_id else None
        score = (scores.get(cve_id) if cve_id else None) or {}
        finding["epss_score"] = score.get("epss_score")
        finding["epss_percentile"] = score.get("epss_percentile")
    return findings
