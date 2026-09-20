from pipeline.stage3_twin.network_diff import NetworkDiffer, _flag_endpoint


def _static(urls=None, ips=None):
    return {"strings": {"findings": {"url_http": urls or [], "ip_address": ips or []}}}


def test_no_injected_endpoints_is_benign():
    candidate = {"hardcoded_endpoints": ["api.bankofindia.com"]}
    result = NetworkDiffer().diff(_static(urls=["https://api.bankofindia.com/v1"]), candidate)
    assert result["injected_endpoints"] == []
    assert result["c2_confirmed"] is False
    assert result["level_score"] == 0


def test_injected_public_ip_is_suspicious_not_confirmed_c2():
    candidate = {"hardcoded_endpoints": ["api.bankofindia.com"]}
    result = NetworkDiffer().diff(
        _static(urls=["https://api.bankofindia.com", "http://185.22.33.44/collect"], ips=["185.22.33.44"]),
        candidate,
    )
    assert result["c2_confirmed"] is False
    assert result["level_score"] > 0
    hosts = {e["host"] for e in result["injected_endpoints"]}
    assert "185.22.33.44" in hosts


def test_private_ip_not_flagged():
    result = _flag_endpoint("http://10.0.2.2:8969/stream")
    assert result["malicious"] is False


def test_suspicious_tld_flagged():
    result = _flag_endpoint("http://boi-update-secure.xyz/login")
    assert result["malicious"] is False
    assert result["suspicious"] is True
    assert any("TLD" in r for r in result["reason"])


def test_no_reference_is_neutral():
    candidate = {"hardcoded_endpoints": []}
    result = NetworkDiffer().diff(_static(urls=["http://x.io"]), candidate)
    assert result["status"] == "NO_REFERENCE"
    assert result["level_score"] == 0
