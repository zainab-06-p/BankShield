import json
import zipfile

import pytest

from pipeline.stage3_twin.code_diff import code_payload_digest
from pipeline.stage3_twin.engine import AppTwinEngine

REGISTRY = {
    "version": "test",
    "last_updated": "2026-01-01T00:00:00Z",
    "known_malicious_certs": [],
    "apps": [
        {
            "bank": "Bank of India",
            "app_name": "BOI Mobile",
            "package_name": "com.bankofindia.BOIMobile",
            "version_name": "3.2.1",
            "version_code": "321",
            "sha256": "a" * 64,
            "apk_path": "",
            "cert_sha256_fingerprint": "3A:F1:22:44:AA:BB:CC:DD:EE:FF:11:22:33:44:55:66:77:88:99:00:AA:BB:CC:DD:EE:FF:11:22:33:44:55:66",
            "cert_issuer": "O=Bank of India",
            "permissions": ["android.permission.INTERNET", "android.permission.CAMERA"],
            "hardcoded_endpoints": ["netbanking.bankofindia.co.in"],
            "resource_phash_corpus": {},
            "class_inventory": {"class_names": ["com.bankofindia.mobile.LoginActivity"]},
        }
    ],
}


def _write_registry(tmp_path) -> str:
    path = tmp_path / "psb_registry.json"
    path.write_text(json.dumps(REGISTRY))
    return str(path)


def _static_result(pkg="com.bankofindia.BOIMobile", cert_fp="7B:22:FF:00:AA:BB:CC:DD:EE:FF:11:22:33:44:55:66:77:88:99:00:AA:BB:CC:DD:EE:FF:11:22:33:44:55:66"):
    # Default cert_fp deliberately differs from the registry cert — a
    # re-signed clone uses the attacker's key.
    return {
        "manifest": {
            "package_name": pkg,
            "permissions": ["android.permission.INTERNET", "android.permission.CAMERA",
                            "android.permission.READ_SMS"],
            "exported_components": [{"name": ".SmsReceiver", "type": "receiver", "exported": True, "permission": None}],
        },
        "certificate": {
            "sha256_fingerprint": cert_fp,
            "issuer": "CN=Test",
            "is_self_signed": True,
            "is_debug_cert": True,
        },
        "strings": {"findings": {"url_http": ["http://netbanking.bankofindia.co.in/", "http://185.22.33.44/collect"], "ip_address": ["185.22.33.44"]}},
    }


def test_exact_package_match_identified(tmp_path):
    engine = AppTwinEngine(_write_registry(tmp_path))
    candidate = engine._identify_candidate(_static_result())
    assert candidate is not None
    assert candidate["package_name"] == "com.bankofindia.BOIMobile"


def test_typosquat_match_identified(tmp_path):
    engine = AppTwinEngine(_write_registry(tmp_path))
    candidate = engine._identify_candidate(_static_result(pkg="com.bankofinida.BOIMobile"))
    assert candidate is not None
    assert candidate["package_name"] == "com.bankofindia.BOIMobile"


def test_unrelated_package_no_match(tmp_path):
    engine = AppTwinEngine(_write_registry(tmp_path))
    candidate = engine._identify_candidate(_static_result(pkg="org.adaway"))
    assert candidate is None


def test_no_match_returns_no_match_report(tmp_path):
    engine = AppTwinEngine(_write_registry(tmp_path))
    result = engine.analyze("/tmp/nonexistent.apk", _static_result(pkg="org.adaway"), "/tmp/w")
    assert result["status"] == "NO_MATCH"
    assert result["tamper_risk_score"] == 0


def test_matched_runs_all_five_levels(tmp_path):
    engine = AppTwinEngine(_write_registry(tmp_path))
    result = engine.analyze("/tmp/nonexistent.apk", _static_result(), str(tmp_path))
    assert result["status"] == "MATCHED"
    assert set(result["levels"].keys()) == {"L1", "L2", "L3", "L4", "L5"}
    assert result["tamper_risk_score"] > 0
    assert result["levels"]["L1"]["status"] == "MISMATCH"
    assert result["levels"]["L2"]["status"] == "COMPLETED"
    # An IP literal alone is not confirmed C2 and cannot earn the C2 bonus.
    assert result["c2_confirmed"] is False


def test_starter_registry_lists_are_not_measured_references(tmp_path):
    engine = AppTwinEngine(_write_registry(tmp_path))
    engine.registry["apps"][0]["sha256"] = ""
    result = engine.analyze("unused.apk", _static_result(), str(tmp_path))
    assert result["levels"]["L2"]["status"] == "NO_REFERENCE"
    assert result["levels"]["L5"]["status"] == "NO_REFERENCE"


def test_cert_mismatch_escalates(tmp_path):
    engine = AppTwinEngine(_write_registry(tmp_path))
    static = _static_result(cert_fp="00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00")
    result = engine.analyze("/tmp/nonexistent.apk", static, str(tmp_path))
    assert result["levels"]["L1"]["match"] is False
    assert result["levels"]["L1"]["level_score"] == 100


def test_exact_package_resigned_clone_floor(tmp_path):
    """Re-signed APK with identical code/permissions must still be HIGH."""
    engine = AppTwinEngine(_write_registry(tmp_path))
    engine.registry["apps"][0]["permissions"] = [
        "android.permission.INTERNET", "android.permission.CAMERA",
        "android.permission.READ_SMS",
    ]
    result = engine.analyze("unused.apk", _static_result(), str(tmp_path))
    assert result["levels"]["L1"]["status"] == "MISMATCH"
    assert result["tamper_risk_score"] >= 65
    assert result["risk_classification"] in ("HIGH", "CRITICAL")


def test_code_payload_clone_identified_without_name_match(tmp_path):
    """A rebranded rebuild of a bank app is matched by its compiled code."""
    apk = tmp_path / "rebrand.apk"
    with zipfile.ZipFile(apk, "w") as zf:
        zf.writestr("classes.dex", b"dex\n035\x00 payload reused from the bank app")

    registry = json.loads(json.dumps(REGISTRY))
    registry["apps"][0]["code_digest"] = code_payload_digest(apk)
    path = tmp_path / "code_clone.json"
    path.write_text(json.dumps(registry))

    engine = AppTwinEngine(str(path))
    candidate = engine._identify_candidate(
        _static_result(pkg="com.sbi.otpsecureapp"), suspicious_apk=str(apk)
    )
    assert candidate is not None
    assert candidate["package_name"] == "com.bankofindia.BOIMobile"
    assert candidate["_match_type"] == "code_clone"


def test_code_payload_is_not_used_without_identity(tmp_path):
    """Differing code must not be claimed as a clone."""
    apk = tmp_path / "other.apk"
    with zipfile.ZipFile(apk, "w") as zf:
        zf.writestr("classes.dex", b"dex\n035\x00 different code")

    registry = json.loads(json.dumps(REGISTRY))
    registry["apps"][0]["code_digest"] = "0" * 64
    path = tmp_path / "mismatch.json"
    path.write_text(json.dumps(registry))

    engine = AppTwinEngine(str(path))
    assert engine._identify_candidate(
        _static_result(pkg="com.sbi.otpsecureapp"), suspicious_apk=str(apk)
    ) is None


def test_package_aliases_resolve_to_measured_entry(tmp_path):
    registry = json.loads(json.dumps(REGISTRY))
    registry["apps"][0]["package_aliases"] = ["com.old.bankofindia"]
    path = tmp_path / "aliases.json"
    path.write_text(json.dumps(registry))
    engine = AppTwinEngine(str(path))
    candidate = engine._identify_candidate(_static_result(pkg="com.old.bankofindia"))
    assert candidate is not None
    assert candidate["package_name"] == "com.bankofindia.BOIMobile"
    assert candidate["_match_type"] == "exact"
