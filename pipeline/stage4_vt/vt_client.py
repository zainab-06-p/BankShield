"""Stage 4 — VirusTotal file reputation lookup.

Queries VirusTotal's v3 API for the SHA-256 of the submitted APK and returns
the vendor-engine detection summary. This is a supporting signal that
complements the rule-based (Stage 2) and twin-detection (Stage 3) signals.

Design notes:
  * The result is cached locally in MongoDB (``vt_lookups`` collection) so
    repeated analyses of the same file do not burn rate-limited API quota.
  * API failures (auth, transport, rate-limit exhaustion) never fail the
    whole analysis job — VirusTotal is a supporting signal, so the caller
    handles a non-``COMPLETED`` status gracefully.
  * Uses the *sync* ``httpx.Client`` so the pipeline worker can run it through
    ``asyncio.to_thread`` exactly like the other synchronous stages.
"""

import time
from datetime import datetime, timedelta, timezone
from typing import Any

import httpx
from loguru import logger

DEFAULT_API_URL = "https://www.virustotal.com/api/v3/files"


class VirusTotalError(Exception):
    """Unrecoverable VirusTotal API error (authentication or transport)."""


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _from_timestamp(ts: Any) -> str | None:
    if not ts:
        return None
    try:
        return datetime.fromtimestamp(int(ts), timezone.utc).isoformat()
    except (ValueError, OSError, OverflowError, TypeError):
        return None


def parse_vt_response(sha256: str, payload: dict) -> dict:
    """Pure function: convert a VirusTotal v3 file-report JSON body to the
    BankShield Stage 4 schema.

    See https://docs.virustotal.com/reference/file-info
    """
    attributes = (payload.get("data") or {}).get("attributes") or {}

    stats = attributes.get("last_analysis_stats") or {}
    results = attributes.get("last_analysis_results") or {}

    malicious = int(stats.get("malicious", 0) or 0)
    suspicious = int(stats.get("suspicious", 0) or 0)
    harmless = int(stats.get("harmless", 0) or 0)
    undetected = int(stats.get("undetected", 0) or 0)
    total_engines = int(stats.get("total", len(results)) or 0) or len(results)

    threat_label = (
        (attributes.get("popular_threat_classification") or {})
        .get("suggested_threat_label")
    )

    top_flagged = []
    for engine, detail in results.items():
        if detail.get("category") in ("malicious", "suspicious"):
            top_flagged.append({
                "engine": engine,
                "category": detail.get("category"),
                "result": detail.get("result"),
            })
    top_flagged.sort(key=lambda e: e["engine"])
    top_flagged = top_flagged[:10]

    return {
        "status": "COMPLETED",
        "sha256": sha256,
        "malicious_count": malicious,
        "suspicious_count": suspicious,
        "harmless_count": harmless,
        "undetected_count": undetected,
        "total_engines": total_engines,
        "detection_ratio": round(malicious / total_engines, 4) if total_engines else 0.0,
        "reputation": attributes.get("reputation"),
        "threat_label": threat_label,
        "top_flagged_engines": top_flagged,
        "first_submission_date": _from_timestamp(attributes.get("first_submission_date")),
        "last_analysis_date": _from_timestamp(attributes.get("last_analysis_date")),
        "last_analysis_stats": stats,
        "looked_up_at": _now_iso(),
        "cached": False,
    }


def _empty_lookup(sha256: str, status: str, extra: dict | None = None) -> dict:
    result = {
        "status": status,
        "sha256": sha256,
        "malicious_count": 0,
        "suspicious_count": 0,
        "total_engines": 0,
        "detection_ratio": 0.0,
        "looked_up_at": _now_iso(),
        "cached": False,
    }
    if extra:
        result.update(extra)
    return result


class VirusTotalClient:
    """Sync VirusTotal v3 client with a local MongoDB-backed cache."""

    def __init__(
        self,
        api_key: str,
        api_url: str = DEFAULT_API_URL,
        timeout: int = 30,
        max_retries: int = 3,
        cache_ttl_days: int = 30,
        cache_collection: Any = None,
    ):
        self.api_key = api_key
        self.api_url = api_url.rstrip("/")
        self.timeout = timeout
        self.max_retries = max(0, int(max_retries))
        self.cache_ttl = timedelta(days=cache_ttl_days)
        # Inject a cache store for testability; default to the shared Mongo db.
        self.cache_collection = cache_collection

    # -- cache helpers -------------------------------------------------------
    def _cache_store(self):
        if self.cache_collection is not None:
            return self.cache_collection
        from backend.database import get_sync_db
        return get_sync_db()["vt_lookups"]

    def _from_cache(self, sha256: str) -> dict | None:
        try:
            doc = self._cache_store().find_one({"sha256": sha256})
        except Exception as e:
            logger.debug(f"VT cache read failed: {e}")
            return None
        if not doc:
            return None

        cached_at = doc.get("cached_at")
        if cached_at:
            try:
                age = datetime.now(timezone.utc) - datetime.fromisoformat(cached_at)
            except (ValueError, TypeError):
                age = None
            if age is not None and age > self.cache_ttl:
                return None

        result = doc.get("result")
        if result:
            result = dict(result)
            result["cached"] = True
            result["status"] = "CACHE_HIT"
        return result

    def _to_cache(self, sha256: str, result: dict) -> None:
        doc = {"sha256": sha256, "result": result, "cached_at": _now_iso()}
        try:
            self._cache_store().update_one({"sha256": sha256}, {"$set": doc}, upsert=True)
        except Exception as e:
            logger.debug(f"VT cache write failed: {e}")

    # -- public API ----------------------------------------------------------
    def lookup(self, sha256: str) -> dict:
        cached = self._from_cache(sha256)
        if cached:
            return cached

        result = self._request(sha256)

        # Only cache authoritative lookups — never cache error/limited states.
        if result["status"] in ("COMPLETED", "NOT_FOUND"):
            self._to_cache(sha256, result)
        return result

    # -- HTTP ----------------------------------------------------------------
    def _request(self, sha256: str) -> dict:
        url = f"{self.api_url}/{sha256}"
        headers = {"x-apikey": self.api_key}

        for attempt in range(self.max_retries + 1):
            try:
                resp = httpx.get(url, headers=headers, timeout=self.timeout)
            except httpx.HTTPError as e:
                logger.warning(f"VT transport error ({sha256[:12]}... attempt {attempt + 1}): {e}")
                if attempt < self.max_retries:
                    time_sleep(min(30, 2 ** attempt))
                    continue
                return _empty_lookup(
                    sha256, "ERROR", {"message": f"VirusTotal transport error: {e}"}
                )

            if resp.status_code == 200:
                result = parse_vt_response(sha256, resp.json())
                return result
            if resp.status_code == 404:
                # VirusTotal has never seen this hash.
                return _empty_lookup(sha256, "NOT_FOUND")
            if resp.status_code == 401:
                raise VirusTotalError(
                    "VirusTotal authentication failed (check VIRUSTOTAL_API_KEY)"
                )
            if resp.status_code == 429 or resp.status_code >= 500:
                if attempt < self.max_retries:
                    wait = min(60, 2 ** attempt)
                    retry_after = resp.headers.get("retry-after")
                    if retry_after and retry_after.isdigit():
                        wait = max(wait, int(retry_after))
                    logger.warning(
                        f"VT responded {resp.status_code}; retrying in {wait}s "
                        f"(attempt {attempt + 1}/{self.max_retries})"
                    )
                    time_sleep(wait)
                    continue
                status = "RATE_LIMITED" if resp.status_code == 429 else "ERROR"
                return _empty_lookup(
                    sha256, status, {"message": f"VirusTotal responded {resp.status_code}"}
                )
            # Any other non-2xx: treat as an unrecoverable error for this lookup.
            return _empty_lookup(
                sha256, "ERROR", {"message": f"VirusTotal responded {resp.status_code}"}
            )

        return _empty_lookup(sha256, "ERROR", {"message": "Exhausted retries"})


def time_sleep(seconds: float) -> None:
    """Indirection over ``time.sleep`` so tests can disable backoff."""
    time.sleep(seconds)


def check_reputation(sha256: str) -> dict:
    """Build a client from settings and look up a hash (pipeline helper)."""
    from backend.config import settings

    client = VirusTotalClient(
        api_key=settings.virustotal_api_key,
        api_url=settings.virustotal_api_url,
        timeout=settings.virustotal_timeout_seconds,
        max_retries=settings.virustotal_max_retries,
        cache_ttl_days=settings.virustotal_cache_ttl_days,
    )
    return client.lookup(sha256)


def run_stage4_vt(sha256: str) -> dict:
    """Stage 4 entry point used by the pipeline worker.

    Respects the feature flag and key presence; never raises — a missing key
    or downstream error is recorded as a non-``COMPLETED`` status so the rest
    of the pipeline still completes.
    """
    from backend.config import settings

    if not settings.virustotal_enabled:
        return {
            "status": "DISABLED",
            "message": "VirusTotal lookup disabled (VIRUSTOTAL_ENABLED=false)",
            "sha256": sha256,
        }
    if not settings.virustotal_api_key:
        return {
            "status": "NO_API_KEY",
            "message": "VIRUSTOTAL_API_KEY not configured — lookup skipped",
            "sha256": sha256,
        }
    try:
        return check_reputation(sha256)
    except VirusTotalError as e:
        logger.warning(f"Stage 4 (VIRUSTOTAL) skipped for {sha256[:12]}...: {e}")
        return {"status": "ERROR", "message": str(e), "sha256": sha256}
