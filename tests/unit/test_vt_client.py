import datetime

import httpx
import pytest

from pipeline.stage4_vt.vt_client import (
    VirusTotalClient,
    VirusTotalError,
    parse_vt_response,
    run_stage4_vt,
)

SHA = "a" * 64


def _payload(malicious=43, suspicious=5, undetected=24, engines=72):
    results = {}
    for i in range(engines):
        engine = f"Engine{i:02d}"
        if i < malicious:
            results[engine] = {"category": "malicious", "result": "Trojan.Android"}
        elif i < malicious + suspicious:
            results[engine] = {"category": "suspicious", "result": "Heuristic"}
        else:
            results[engine] = {"category": "undetected", "result": "clean"}
    return {
        "data": {
            "type": "file",
            "attributes": {
                "last_analysis_stats": {
                    "harmless": 0,
                    "malicious": malicious,
                    "suspicious": suspicious,
                    "undetected": undetected,
                    "timeout": 0,
                    "total": engines,
                },
                "last_analysis_results": results,
                "reputation": -73,
                "popular_threat_classification": {
                    "suggested_threat_label": "trojan.android/cerberus"
                },
                "first_submission_date": 1700000000,
                "last_analysis_date": 1710000000,
            },
        }
    }


class FakeResponse:
    def __init__(self, status_code, payload=None, headers=None):
        self.status_code = status_code
        self._payload = payload
        self.headers = headers or {}

    def json(self):
        return self._payload or {}


class FakeCache:
    """In-memory stand-in for the Mongo ``vt_lookups`` collection."""

    def __init__(self, docs=None):
        self.docs = docs or {}

    def find_one(self, filter_):
        return self.docs.get(filter_.get("sha256"))

    def update_one(self, filter_, update, upsert=False):
        self.docs[filter_.get("sha256")] = update["$set"]


# ── Response parsing ────────────────────────────────────────────────────────
def test_parse_vt_response_full():
    result = parse_vt_response(SHA, _payload(malicious=43, engines=72))

    assert result["status"] == "COMPLETED"
    assert result["sha256"] == SHA
    assert result["malicious_count"] == 43
    assert result["suspicious_count"] == 5
    assert result["total_engines"] == 72
    assert result["detection_ratio"] == pytest.approx(43 / 72, abs=1e-4)
    assert result["reputation"] == -73
    assert result["threat_label"] == "trojan.android/cerberus"
    assert result["first_submission_date"].startswith("2023-11-14")
    assert len(result["top_flagged_engines"]) == min(48, 10)


def test_parse_vt_response_missing_fields():
    result = parse_vt_response(SHA, {"data": {"attributes": {}}})
    assert result["malicious_count"] == 0
    assert result["total_engines"] == 0
    assert result["detection_ratio"] == 0.0
    assert result["threat_label"] is None
    assert result["cached"] is False


# ── HTTP behaviour ──────────────────────────────────────────────────────────
def _client(monkeypatch, responses, max_retries=3):
    calls = []

    def fake_get(*args, **kwargs):
        calls.append((args, kwargs))
        resp = responses.pop(0)
        if isinstance(resp, Exception):
            raise resp
        return resp

    monkeypatch.setattr("pipeline.stage4_vt.vt_client.httpx.get", fake_get)
    monkeypatch.setattr("pipeline.stage4_vt.vt_client.time_sleep", lambda s: None)
    client = VirusTotalClient(
        api_key="test-key", max_retries=max_retries, cache_collection=FakeCache()
    )
    return client, calls


def test_lookup_success(monkeypatch):
    client, calls = _client(monkeypatch, [FakeResponse(200, _payload())])
    result = client.lookup(SHA)

    assert result["status"] == "COMPLETED"
    assert result["cached"] is False
    assert calls[0][1]["headers"] == {"x-apikey": "test-key"}
    # Authoritative result must have been cached.
    assert client._cache_store().docs[SHA]["result"]["status"] == "COMPLETED"


def test_lookup_not_found(monkeypatch):
    client, calls = _client(monkeypatch, [FakeResponse(404)])
    result = client.lookup(SHA)

    assert result["status"] == "NOT_FOUND"
    assert result["malicious_count"] == 0


def test_lookup_unauthorized_raises(monkeypatch):
    client, calls = _client(monkeypatch, [FakeResponse(401)])
    with pytest.raises(VirusTotalError):
        client.lookup(SHA)


def test_lookup_retries_on_rate_limit(monkeypatch):
    client, calls = _client(
        monkeypatch,
        [FakeResponse(429, headers={"retry-after": "2"}), FakeResponse(200, _payload())],
    )
    result = client.lookup(SHA)

    assert result["status"] == "COMPLETED"
    assert len(calls) == 2


def test_lookup_rate_limit_exhausted(monkeypatch):
    client, calls = _client(monkeypatch, [FakeResponse(429), FakeResponse(429)], max_retries=1)
    result = client.lookup(SHA)

    assert result["status"] == "RATE_LIMITED"
    assert result["malicious_count"] == 0
    assert len(calls) == 2
    # Transient failures must NOT be cached.
    assert client._cache_store().docs.get(SHA) is None


def test_lookup_transport_error_recovers(monkeypatch):
    client, calls = _client(
        monkeypatch,
        [httpx.ConnectError("boom"), FakeResponse(200, _payload())],
    )
    result = client.lookup(SHA)

    assert result["status"] == "COMPLETED"
    assert len(calls) == 2


# ── Cache behaviour ─────────────────────────────────────────────────────────
def _cached_doc(cached_at=None):
    result = parse_vt_response(SHA, _payload(malicious=3, engines=72))
    return {"sha256": SHA, "result": result, "cached_at": cached_at or _now_iso()}


def _now_iso():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def test_cache_hit_skips_http(monkeypatch):
    cache = FakeCache({SHA: _cached_doc()})
    client = VirusTotalClient(api_key="k", cache_collection=cache)

    def boom(*args, **kwargs):
        raise AssertionError("HTTP must not be called on a cache hit")

    monkeypatch.setattr("pipeline.stage4_vt.vt_client.httpx.get", boom)
    result = client.lookup(SHA)

    assert result["status"] == "CACHE_HIT"
    assert result["cached"] is True


def test_cache_expired_refetches(monkeypatch):
    stale = _now_iso()
    old = (datetime.datetime.now(datetime.timezone.utc)
           - datetime.timedelta(days=60)).isoformat()
    cache = FakeCache({SHA: _cached_doc(old)})
    client, calls = _client(monkeypatch, [FakeResponse(200, _payload())])
    client.cache_collection = cache

    result = client.lookup(SHA)
    assert result["status"] == "COMPLETED"
    assert len(calls) == 1


# ── Pipeline entry point ────────────────────────────────────────────────────
def test_run_stage4_disabled(monkeypatch):
    from backend.config import settings

    monkeypatch.setattr(settings, "virustotal_enabled", False)
    result = run_stage4_vt(SHA)
    assert result["status"] == "DISABLED"


def test_run_stage4_no_api_key(monkeypatch):
    from backend.config import settings

    monkeypatch.setattr(settings, "virustotal_enabled", True)
    monkeypatch.setattr(settings, "virustotal_api_key", "")
    result = run_stage4_vt(SHA)
    assert result["status"] == "NO_API_KEY"
