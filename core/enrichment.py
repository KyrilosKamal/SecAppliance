"""KEV + EPSS enrichment for online CVE findings (online mode only).

- CISA Known Exploited Vulnerabilities catalog: is this CVE known to be
  exploited in the wild, and since when?
- FIRST EPSS: probability of exploitation in the next 30 days.

Both are fetched at most once per cache TTL (7 days, like the CIRCL
cache) into the data directory. Every failure degrades to ``None``
(unknown) — enrichment never invents a value and never fails a scan.
This module is only called from the online lookup path; ``--offline``
never reaches it.
"""

import asyncio
import json
import time
from pathlib import Path
from typing import Any, Dict, List, Optional


from utils.logger import logger

KEV_URL = ("https://www.cisa.gov/sites/default/files/feeds/"
           "known_exploited_vulnerabilities.json")
EPSS_URL = "https://api.first.org/data/v1/epss"
TIMEOUT = 10.0
CACHE_TTL_SECONDS = 7 * 24 * 3600


async def _fetch_json(session, url, params=None):
    async with session.get(url, params=params) as response:
        if response.status != 200:
            logger.warning(f"Enrichment fetch {url} returned HTTP {response.status}")
            return None
        return await response.json(content_type=None)


def _read_cache(cache_dir, name):
    if not cache_dir:
        return None
    path = Path(cache_dir) / name
    try:
        if time.time() - path.stat().st_mtime > CACHE_TTL_SECONDS:
            return None
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return None


def _write_cache(cache_dir, name, payload) -> None:
    if not cache_dir:
        return
    try:
        path = Path(cache_dir) / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(payload), encoding="utf-8")
    except Exception as exc:
        logger.debug(f"Could not write enrichment cache {name}: {exc}")


async def _kev_catalog(session, cache_dir) -> Optional[Dict[str, Any]]:
    """Return {cve_id: date_added} or None when the catalog is unavailable."""
    cached = _read_cache(cache_dir, "kev_cache.json")
    if isinstance(cached, dict):
        return cached
    try:
        payload = await asyncio.wait_for(_fetch_json(session, KEV_URL), TIMEOUT)
    except Exception as exc:
        logger.warning(f"KEV catalog fetch failed: {exc}")
        return None
    if not isinstance(payload, dict):
        return None
    catalog = {}
    for entry in payload.get("vulnerabilities") or []:
        if isinstance(entry, dict) and entry.get("cveID"):
            catalog[entry["cveID"]] = entry.get("dateAdded")
    _write_cache(cache_dir, "kev_cache.json", catalog)
    return catalog


async def _epss_scores(session, cve_ids, cache_dir) -> Dict[str, Dict[str, Any]]:
    """Return {cve_id: {epss_score, epss_percentile}}; missing = unknown."""
    cached = _read_cache(cache_dir, "epss_cache.json")
    scores = dict(cached) if isinstance(cached, dict) else {}
    wanted = [c for c in cve_ids if c not in scores]
    if wanted:
        try:
            payload = await asyncio.wait_for(
                _fetch_json(session, EPSS_URL, params={"cve": ",".join(wanted)}),
                TIMEOUT,
            )
        except Exception as exc:
            logger.warning(f"EPSS fetch failed: {exc}")
            payload = None
        if isinstance(payload, dict):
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
    return scores


async def enrich_findings(session, findings: List[Dict[str, Any]],
                          cache_dir=None) -> List[Dict[str, Any]]:
    """Add kev/kev_date_added/epss_score/epss_percentile to findings.

    Unknown stays None: kev is True/False only when the catalog was
    actually obtained; EPSS is a float only when FIRST returned one.
    """
    if not findings:
        return findings
    cve_ids = [f["cve_id"] for f in findings if f.get("cve_id")]
    catalog = await _kev_catalog(session, cache_dir)
    scores = await _epss_scores(session, cve_ids, cache_dir)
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
