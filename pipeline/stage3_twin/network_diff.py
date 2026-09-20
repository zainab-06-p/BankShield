import ipaddress
import re
from urllib.parse import urlparse

WEIGHT = 0.05

# TLDs that are disproportionately abused for phishing / C2.
SUSPICIOUS_TLDS = {".xyz", ".top", ".tk", ".ml", ".ga", ".cf", ".gq", ".cc", ".info", ".icu", ".site", ".online", ".live", ".click"}
SUSPICIOUS_KEYWORDS = ("update", "secure", "login", "verify", "wallet", "otp", "apk", "download")

_IP_RE = re.compile(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$")


def _normalize_endpoint(raw: str) -> str:
    """Lowercase host (optionally from a full URL) for set comparison."""
    raw = raw.strip()
    if raw.lower().startswith("http://") or raw.lower().startswith("https://"):
        try:
            parsed = urlparse(raw)
            host = parsed.hostname or ""
            port = parsed.port
            return f"{host}:{port}" if port else host
        except ValueError:
            pass
    return raw.lower().split("/")[0]


def _is_private_ip(host: str) -> bool:
    try:
        return ipaddress.ip_address(host).is_private
    except ValueError:
        return False


def _flag_endpoint(endpoint: str) -> dict:
    """Local heuristic flagging; external reputation (AbuseIPDB/URLhaus/WHOIS)
    is a documented production extension that needs API keys + network."""
    host = _normalize_endpoint(endpoint)
    result = {
        "url": endpoint,
        "host": host,
        "type": "IP" if _IP_RE.match(host) else "DOMAIN",
        "external_reputation": "NOT_ENABLED",
        "malicious": False,
        "suspicious": False,
        "reason": [],
    }

    if _IP_RE.match(host):
        if not _is_private_ip(host):
            result["suspicious"] = True
            result["reason"].append("public IP literal endpoint not in bank corpus")
        return result

    lower_host = host
    if any(lower_host.endswith(tld) for tld in SUSPICIOUS_TLDS):
        result["suspicious"] = True
        result["reason"].append("abuse-prone TLD")
    if any(kw in lower_host for kw in SUSPICIOUS_KEYWORDS):
        result["reason"].append(f"social-engineering keyword '{next(k for k in SUSPICIOUS_KEYWORDS if k in lower_host)}'")
        result["suspicious"] = True
    return result


class NetworkDiffer:
    """
    Level 5 — Network Endpoint Diff.

    Identifies injected C2 / phishing endpoints by diffing the suspicious
    APK's hardcoded URLs+IPs (Stage 2 string findings) against the reference
    PSB app's official endpoint list.
    """

    def diff(self, static_result: dict, candidate: dict) -> dict:
        if "findings" not in (static_result.get("strings") or {}):
            return {"level": "L5_NETWORK", "status": "UNAVAILABLE", "level_score": 0,
                    "score_contribution": 0, "injected_endpoints": [],
                    "injected_endpoints_total": 0, "c2_confirmed": False}
        findings = (static_result.get("strings") or {}).get("findings") or {}
        suspicious_urls = findings.get("url_http") or []
        suspicious_ips = findings.get("ip_address") or []

        suspicious = {
            _normalize_endpoint(u) for u in suspicious_urls
        } | {ip for ip in suspicious_ips if _IP_RE.match(ip)}

        legitimate = {
            _normalize_endpoint(e) for e in (candidate.get("hardcoded_endpoints") or [])
        }

        injected = sorted(suspicious - legitimate)
        flagged = [_flag_endpoint(e) for e in injected]
        # Local host heuristics cannot establish maliciousness or confirmed C2.
        c2_confirmed = False

        output = {
            "level": "L5_NETWORK",
            "legitimate_endpoints": sorted(legitimate),
            "injected_endpoints": flagged,
            "injected_endpoints_total": len(flagged),
            "c2_confirmed": c2_confirmed,
        }

        if not legitimate:
            output.update(injected_endpoints=[], injected_endpoints_total=0, c2_confirmed=False)
            output["status"] = "NO_REFERENCE"
            output["level_score"] = 0
            output["score_contribution"] = 0
            return output

        output["status"] = "COMPLETED"
        if c2_confirmed:
            level_score = 100.0
        else:
            level_score = min(50.0, len(flagged) * 10.0)
        output["level_score"] = level_score
        output["score_contribution"] = round(level_score * WEIGHT, 2)
        return output
