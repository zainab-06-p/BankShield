from pathlib import Path

import numpy as np
import pytest

from pipeline.stage5_features.extractor import FeatureExtractor
from pipeline.stage5_features.schema import FEATURE_NAMES, SCHEMA_VERSION
from pipeline.stage6_ml import predictor


def test_fallback_discloses_unavailable_model(tmp_path):
    result = predictor.predict(FeatureExtractor().extract(), models_dir=tmp_path)
    assert result["method"] == "rule_based"
    assert result["risk_class"] == "LOW"
    assert result["confidence_kind"] == "uncalibrated_heuristic"
    assert result["fallback_reason"]


def test_invalid_vectors_rejected_even_when_artifacts_unavailable(tmp_path):
    with pytest.raises(ValueError):
        predictor.predict([0.] * 3, tmp_path)
    with pytest.raises(AssertionError):
        predictor.predict([2.] * len(FEATURE_NAMES), tmp_path)


def test_ensemble_applies_saved_threshold_instead_of_argmax(monkeypatch):
    class Model:
        def predict_proba(self, X):
            return np.tile([.1, .15, .45, .3], (len(X), 1))
    metadata = {"model_version": "test", "decision_policy": {"malicious_threshold": .8}}
    monkeypatch.setattr(predictor, "load_ensemble", lambda _: (Model(), Model(), Model(), metadata))
    result = predictor.predict_ensemble(FeatureExtractor().extract())
    assert result["risk_class"] == "MEDIUM"
    assert result["confidence"] == .15
    assert result["confidence_kind"] == "sigmoid_calibrated_probability"


def test_shipped_model_satisfies_its_declared_contract_or_is_rejected():
    """An uncertified artifact must never load; a certified one must fit it."""
    meta_path = predictor.MODEL_DIR / "model_metadata.json"
    if not meta_path.exists():
        pytest.skip("No shipped artifacts")
    import json
    metadata = json.loads(meta_path.read_text())
    certified = (metadata.get("schema_version") == SCHEMA_VERSION
                 or metadata.get("subset_of_schema") is not None)
    if not certified:
        with pytest.raises(predictor.ModelUnavailableError):
            predictor.load_ensemble()
        return
    rf, _xgb, _meta, loaded = predictor.load_ensemble()
    names = predictor.model_feature_names(loaded)
    assert rf.n_features_in_ == len(names)
    assert set(names) <= set(FEATURE_NAMES)


def _twin_result(cert_match: bool) -> dict:
    return {
        "status": "MATCHED",
        "reference_available": True,
        "levels": {
            "L1": {
                "status": "MATCH" if cert_match else "MISMATCH",
                "match": cert_match,
                "level_score": 0.0 if cert_match else 100.0,
                "score_contribution": 0.0 if cert_match else 35.0,
                "known_malicious_cert": False,
            },
            "L2": {"status": "COMPLETED", "level_score": 0.0,
                   "critical_permissions_injected": []},
            "L3": {"status": "COMPLETED", "level_score": 0.0,
                   "injected_classes_total": 0, "injected_classes": []},
            "L4": {"status": "COMPLETED", "level_score": 0.0,
                   "ui_similarity_score": 0.0, "classification": "UNRELATED"},
            "L5": {"status": "COMPLETED", "level_score": 0.0,
                   "injected_endpoints": []},
        },
    }


def _genuine_static():
    """A real bank app: OTP/SMS handling, SDK URLs, self-signed cert."""
    return {
        "manifest": {
            "package_name": "com.sbi.lotusintouch",
            "permissions": ["android.permission.READ_SMS",
                            "android.permission.RECEIVE_SMS",
                            "android.permission.RECEIVE_BOOT_COMPLETED"],
            "intent_filters": ["android.provider.Telephony.SMS_RECEIVED"],
            "application_flags": {"allow_backup": True},
        },
        "permissions": {"CRITICAL": ["android.permission.READ_SMS"],
                        "HIGH": ["android.permission.RECEIVE_SMS"],
                        "MEDIUM": [], "LOW": ["android.permission.RECEIVE_BOOT_COMPLETED"]},
        "certificate": {"is_self_signed": True, "is_debug_cert": False,
                        "validity_days": 9000, "days_since_issued": 800},
        "strings": {
            "findings": {"base64_payload": ["QUJD"], "suspicious_commands": ["su"],
                         "otp_regex": ["\\d{6}"], "url_http": [f"https://u{i}.com" for i in range(12)],
                         "ip_address": [f"10.0.0.{i}" for i in range(3)]},
            "has_suspicious_urls": True,
        },
    }


def _genuine_twin(cert_match=True):
    """A measured reference whose signature either matches or does not."""
    return {
        "status": "MATCHED",
        "reference_available": True,
        "levels": {
            "L1": {"status": "MATCH" if cert_match else "MISMATCH", "match": cert_match,
                   "level_score": 0.0 if cert_match else 100.0,
                   "score_contribution": 0.0 if cert_match else 35.0,
                   "known_malicious_cert": False},
            "L2": {"status": "COMPLETED", "level_score": 20.0 if not cert_match else 0.0,
                   "typosquat_detected": not cert_match,
                   "critical_permissions_injected": []},
            "L3": {"status": "NO_REFERENCE", "level_score": 0,
                   "class_similarity_score": 0.0, "injected_classes": []},
            "L4": {"status": "UNAVAILABLE", "level_score": 0, "ui_similarity_score": 0.0},
            "L5": {"status": "NO_REFERENCE", "level_score": 0, "injected_endpoints": []},
        },
    }


def test_genuine_bank_app_is_low_despite_its_own_otp_code():
    vector = FeatureExtractor().extract(_genuine_static(), _genuine_twin(cert_match=True))
    result = predictor.rule_based_predict(vector)
    assert result["risk_class"] == "LOW"
    assert result["score"] <= 8.0

    # Same app, but the signing certificate does not match the measured reference.
    clone = predictor.rule_based_predict(
        FeatureExtractor().extract(_genuine_static(), _genuine_twin(cert_match=False))
    )
    assert clone["risk_class"] in ("HIGH", "CRITICAL")
    assert clone["risk_class"] != result["risk_class"]


def test_typosquat_fake_with_reference_certificate_is_escalated():
    """``com.sbi.lotuzintouch`` impersonates the real package and is re-signed."""
    static = _genuine_static()
    static["manifest"] = dict(static["manifest"], package_name="com.sbi.lotuzintouch")
    vector = FeatureExtractor().extract(static, _genuine_twin(cert_match=False))
    result = predictor.predict(vector, models_dir=Path("missing-models"))
    assert result["risk_class"] in ("HIGH", "CRITICAL")

    # A model/rule verdict of MEDIUM must still be lifted by measured clone
    # evidence, so the escalation does not depend on the rule-based path.
    policy = predictor.apply_evidence_policy(
        {"risk_class": "MEDIUM", "confidence": 0.7, "probabilities": {},
         "method": "stacked_ensemble"},
        vector,
    )
    assert policy["risk_class"] in ("HIGH", "CRITICAL")
    assert policy["risk_class_source"] == "evidence_policy"
    assert any(e["rule"] == "resigned_reference_clone" for e in policy["policy_adjustments"])


def test_unmatched_malicious_fake_reaches_high_without_a_bank_reference():
    """A fake that does not impersonate a known package: no twin match at all."""
    perms = ["android.permission.READ_SMS", "android.permission.RECEIVE_SMS",
             "android.permission.SEND_SMS", "android.permission.BIND_ACCESSIBILITY_SERVICE",
             "android.permission.SYSTEM_ALERT_WINDOW"]
    from pipeline.stage2_static.permission_analyzer import classify_permissions

    static = {
        "manifest": {"package_name": "com.secure.otp.verify",
                     "permissions": perms,
                     "intent_filters": [], "application_flags": {}},
        "permissions": classify_permissions(perms),
        "certificate": {"is_self_signed": True, "is_debug_cert": False,
                        "validity_days": 365, "days_since_issued": 10},
        "strings": {"findings": {"otp_regex": ["\\d{4,6}"], "base64_payload": ["QUJD"]},
                    "has_suspicious_urls": True},
    }
    vector = FeatureExtractor().extract(static, {"status": "NO_MATCH"})
    result = predictor.predict(vector, models_dir=Path("missing-models"))
    assert result["risk_class"] in ("HIGH", "CRITICAL")


def test_virustotal_detections_escalate_and_zero_detections_never_downgrade():
    vector = FeatureExtractor().extract(_genuine_static(), _genuine_twin(cert_match=True))
    bad = {"status": "COMPLETED", "malicious_count": 18, "total_engines": 70}
    result = predictor.predict(vector, models_dir=Path("missing-models"), vt=bad)
    assert result["risk_class"] in ("HIGH", "CRITICAL")
    assert any(e["rule"].startswith("virustotal") for e in result["policy_adjustments"])

    clean = {"status": "COMPLETED", "malicious_count": 0, "total_engines": 70}
    assert predictor.predict(vector, models_dir=Path("missing-models"),
                             vt=clean)["risk_class"] == "LOW"
    # Unseen files (no VT record) must not be treated as clean or as malicious.
    unseen = {"status": "NOT_FOUND", "malicious_count": 0, "total_engines": 0}
    assert predictor.predict(vector, models_dir=Path("missing-models"),
                             vt=unseen)["risk_class"] == "LOW"


def test_resigned_reference_clone_reaches_high():
    static = {
        "manifest": {"package_name": "com.snapwork.IDBI", "permissions": []},
        "certificate": {"is_self_signed": True, "is_debug_cert": False,
                        "validity_days": 3650, "days_since_issued": 100},
        "permissions": {},
        "strings": {"findings": {}},
    }
    twin = _twin_result(cert_match=False)
    vector = FeatureExtractor().extract(static, twin)
    values = dict(zip(FEATURE_NAMES, vector))
    assert values["cert_not_psb"] == 1
    assert values["twin_matched"] == 1
    result = predictor.rule_based_predict(vector)
    assert result["score"] >= 25
    assert result["risk_class"] in ("HIGH", "CRITICAL")

    genuine = predictor.rule_based_predict(
        FeatureExtractor().extract(static, _twin_result(cert_match=True))
    )
    assert genuine["risk_class"] != "HIGH"
    assert genuine["score"] < result["score"]
