from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.request
from pathlib import Path

EPSS_API_URL = "https://api.first.org/data/v1/epss"
KEV_FEED_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

DEFAULT_CACHE_DIR = Path("reports/.cache")
EPSS_BATCH_SIZE = 100


def _offline() -> bool:
    return os.environ.get("DEVSEC_THREAT_INTEL_OFFLINE", "").strip() == "1"


def _epss_max_cves() -> int:
    raw = os.environ.get("DEVSEC_EPSS_MAX_CVES", "300").strip()
    try:
        return max(0, int(raw))
    except ValueError:
        return 300


def _load_cache(path: Path) -> dict:
    if not path.exists():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _write_cache(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(data), encoding="utf-8")
    tmp.replace(path)


def _is_fresh(fetched_at: float, ttl_hours: float) -> bool:
    return (time.time() - fetched_at) < (ttl_hours * 3600.0)


def fetch_epss(
    cve_ids: list[str],
    cache_dir: Path = DEFAULT_CACHE_DIR,
    ttl_hours: float = 24.0,
    timeout: float = 10.0,
) -> dict[str, dict]:
    """Return {cve_id: {"epss": float, "percentile": float, "fetched_at": float}} for known CVEs.

    A CVE absent from the returned dict means "no data available" -- never
    synthesize a score. Cached entries are reused until they exceed `ttl_hours`.
    """
    unique_cves = sorted({c for c in cve_ids if c})
    if not unique_cves:
        return {}

    cache_path = cache_dir / "epss.json"
    cache = _load_cache(cache_path)

    stale_or_missing = [
        cve
        for cve in unique_cves
        if cve not in cache or not _is_fresh(cache[cve].get("fetched_at", 0), ttl_hours)
    ]

    if not stale_or_missing or _offline():
        return {cve: cache[cve] for cve in unique_cves if cve in cache}

    to_fetch = stale_or_missing[: _epss_max_cves()]
    truncated = len(stale_or_missing) > len(to_fetch)

    fetched_now = 0.0
    for i in range(0, len(to_fetch), EPSS_BATCH_SIZE):
        batch = to_fetch[i : i + EPSS_BATCH_SIZE]
        url = f"{EPSS_API_URL}?cve={','.join(batch)}"
        try:
            with urllib.request.urlopen(url, timeout=timeout) as resp:
                payload = json.loads(resp.read().decode("utf-8", errors="ignore"))
        except (urllib.error.URLError, TimeoutError, ValueError, OSError):
            # Network/parse failure: keep whatever cache already exists, skip this batch.
            continue

        fetched_now = time.time()
        for row in payload.get("data", []) or []:
            cve = str(row.get("cve", ""))
            if not cve:
                continue
            try:
                epss = float(row.get("epss", 0.0))
                percentile = float(row.get("percentile", 0.0))
            except (TypeError, ValueError):
                continue
            cache[cve] = {"epss": epss, "percentile": percentile, "fetched_at": fetched_now}

    if truncated:
        cache["_truncated"] = True

    _write_cache(cache_path, cache)
    return {cve: cache[cve] for cve in unique_cves if cve in cache}


def fetch_kev(
    cache_dir: Path = DEFAULT_CACHE_DIR,
    ttl_hours: float = 24.0,
    timeout: float = 15.0,
) -> set[str]:
    """Return the set of CVE ids listed in the CISA Known Exploited Vulnerabilities catalog.

    Falls back to the existing cache (even if stale) on any network/parse
    failure, and to an empty set if no cache exists yet -- never fabricates
    KEV membership.
    """
    cache_path = cache_dir / "kev.json"
    cache = _load_cache(cache_path)
    fetched_at = cache.get("fetched_at", 0)
    cve_ids = cache.get("cve_ids", [])

    if _offline() or (cve_ids and _is_fresh(fetched_at, ttl_hours)):
        return set(cve_ids)

    try:
        with urllib.request.urlopen(KEV_FEED_URL, timeout=timeout) as resp:
            payload = json.loads(resp.read().decode("utf-8", errors="ignore"))
        new_cve_ids = sorted(
            {
                str(v.get("cveID"))
                for v in payload.get("vulnerabilities", []) or []
                if v.get("cveID")
            }
        )
        _write_cache(cache_path, {"cve_ids": new_cve_ids, "fetched_at": time.time()})
        return set(new_cve_ids)
    except (urllib.error.URLError, TimeoutError, ValueError, OSError):
        return set(cve_ids)
