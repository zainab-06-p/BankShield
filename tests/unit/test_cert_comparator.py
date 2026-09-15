from pipeline.stage3_twin.cert_comparator import CertificateComparator


def _static(cert_fp="AA:BB:CC", debug=False, self_signed=False):
    return {
        "certificate": {
            "sha256_fingerprint": cert_fp,
            "issuer": "CN=Attacker",
            "is_self_signed": self_signed,
            "is_debug_cert": debug,
        }
    }


def test_matching_cert_no_risk():
    candidate = {"cert_sha256_fingerprint": "aa:bb:cc"}
    result = CertificateComparator().compare(_static("AA:BB:CC"), candidate, {"known_malicious_certs": []})
    assert result["match"] is True
    assert result["level_score"] == 0


def test_mismatched_cert_is_tampering():
    candidate = {"cert_sha256_fingerprint": "11:22:33"}
    result = CertificateComparator().compare(_static("AA:BB:CC"), candidate, {"known_malicious_certs": []})
    assert result["match"] is False
    assert result["level_score"] == 100


def test_no_reference_in_registry_is_neutral():
    candidate = {"cert_sha256_fingerprint": ""}
    result = CertificateComparator().compare(_static(), candidate, {"known_malicious_certs": []})
    assert result["status"] == "NO_REFERENCE"
    assert result["level_score"] == 0


def test_known_malicious_cert_flagged():
    candidate = {"cert_sha256_fingerprint": "AA:BB:CC"}
    result = CertificateComparator().compare(
        _static("AA:BB:CC"), candidate, {"known_malicious_certs": ["aa:bb:cc"]}
    )
    assert result["known_malicious_cert"] is True
    assert result["level_score"] == 100
