import numpy as np
import pytest

from pipeline.stage5_features.extractor import FEATURE_NAMES, validate_feature_vector
from pipeline.stage6_ml import (
    MODEL_DIR,
    ModelUnavailableError,
    load_ensemble,
    predict,
    predict_ensemble,
    rule_based_predict,
)


def _vector(**overrides) -> list[float]:
    """A neutral 52-feature vector (all zeros) with optional overrides."""
    v = dict.fromkeys(FEATURE_NAMES, 0.0)
    for name, value in overrides.items():
        assert name in v, name
        v[name] = value
    return [v[name] for name in FEATURE_NAMES]


@pytest.fixture(scope="module")
def benign_vector():
    """Realistically-benign profile the ensemble should score LOW."""
    return _vector(
        cert_self_signed=0.7,
        cert_not_psb=1.0,
        manifest_min_sdk=0.3,
        manifest_target_sdk=0.6,
    )


@pytest.fixture(scope="module")
def critical_vector():
    """Flagship OTP-clone profile the ensemble should score CRITICAL."""
    return _vector(
        cert_self_signed=1.0,
        cert_not_psb=1.0,
        perm_read_sms=1.0,
        perm_receive_sms=1.0,
        perm_send_sms=1.0,
        perm_system_alert=1.0,
        perm_accessibility=1.0,
        manifest_sms_filter=1.0,
        twin_matched=1.0,
        twin_ui_similarity=1.0,
        twin_cert_score=1.0,
        twin_perm_delta=1.0,
        twin_injected_classes=1.0,
        twin_c2_servers=1.0,
        twin_visual_clone=1.0,
        str_otp_regex=1.0,
        str_base64_payload=1.0,
        str_suspicious_urls=1.0,
        dyn_c2_count=1.0,
        dyn_data_exfiltrated=1.0,
        dyn_overlay=1.0,
        dyn_otp_apis=1.0,
    )


def test_module_contract():
    assert tuple(MODEL_DIR.parts[-2:]) == ("stage6_ml", "models")
    assert MODEL_DIR.is_dir()


def test_ensemble_loads_when_artifacts_present():
    if not (MODEL_DIR / "model_metadata.json").exists():
        pytest.skip("trained artifacts not present in repo")
    rf, xgb, meta, metadata = load_ensemble()
    assert metadata["n_features"] == 52
    assert metadata["classes"] == ["LOW", "MEDIUM", "HIGH", "CRITICAL"]


def test_predict_critical_vector_is_critical(critical_vector):
    result = predict(critical_vector)
    assert result["risk_class"] == "CRITICAL"
    assert 0.0 < result["confidence"] <= 1.0
    assert set(result["probabilities"]) == {"LOW", "MEDIUM", "HIGH", "CRITICAL"}


def test_predict_benign_vector_is_low(benign_vector):
    result = predict(benign_vector)
    assert result["risk_class"] == "LOW"
    assert result["probabilities"]["LOW"] >= result["probabilities"]["MEDIUM"]
    assert result["probabilities"]["LOW"] >= result["probabilities"]["HIGH"]


def test_predict_and_ensemble_agree_with_artifacts(benign_vector):
    if not (MODEL_DIR / "model_metadata.json").exists():
        pytest.skip("trained artifacts not present in repo")
    assert predict(benign_vector)["risk_class"] == predict_ensemble(benign_vector)["risk_class"]


def test_run_stage6_ml_contract():
    from backend.worker import pipeline as _p

    features = {
        "status": "COMPLETED",
        "feature_vector": _vector(cert_self_signed=0.9, cert_not_psb=1.0, perm_read_sms=1.0),
    }
    out = _p.run_stage6_ml(features)
    assert out["status"] == "COMPLETED"
    assert out["risk_class"] in {"LOW", "MEDIUM", "HIGH", "CRITICAL"}
    assert "method" in out
    assert "scored_at" in out


def test_ensemble_rejects_wrong_shape():
    if not (MODEL_DIR / "model_metadata.json").exists():
        pytest.skip("trained artifacts not present in repo")
    with pytest.raises(ValueError):
        predict_ensemble([0.0] * 10)


def test_ensemble_rejects_out_of_range():
    if not (MODEL_DIR / "model_metadata.json").exists():
        pytest.skip("trained artifacts not present in repo")
    bad = [2.0] * 52
    with pytest.raises(AssertionError):
        predict_ensemble(bad)


def test_rule_fallback_on_missing_dir():
    # A directory without artifacts must trigger the rule-based path.
    result = predict(_vector(cert_self_signed=1.0, perm_read_sms=1.0),
                     models_dir=MODEL_DIR / "definitely_missing")
    assert result["method"] == "rule_based"
    assert "fallback_reason" in result


def test_rule_fallback_maps_extremes():
    low = rule_based_predict(_vector())
    assert low["risk_class"] == "LOW"
    crit = rule_based_predict(_vector(perm_read_sms=1.0, manifest_sms_filter=1.0,
                                      twin_c2_servers=1.0, str_otp_regex=1.0,
                                      dyn_data_exfiltrated=1.0, cert_self_signed=1.0,
                                      cert_not_psb=1.0, perm_receive_sms=1.0))
    assert crit["risk_class"] == "CRITICAL"
    assert set(low["probabilities"]) == {"LOW", "MEDIUM", "HIGH", "CRITICAL"}


def test_rule_fallback_validates_shape():
    validate_feature_vector(np.zeros(52, dtype=np.float32))
    with pytest.raises(ValueError):
        rule_based_predict([0.0] * 3)


def test_explainer_aligns_with_ensemble_verdict(benign_vector):
    shap = pytest.importorskip("shap")
    if not (MODEL_DIR / "model_metadata.json").exists():
        pytest.skip("trained artifacts not present in repo")
    from pipeline.stage6_ml.explainer import explain

    result = predict_ensemble(benign_vector)
    explanation = explain(benign_vector, MODEL_DIR)
    assert explanation is not None, "SHAP explainer returned None"
    assert explanation["predicted_class"] == result["risk_class"]
    assert explanation["top_features"], "no top features returned"
    assert len(explanation["top_features"]) <= 8
    for entry in explanation["top_features"]:
        assert "feature" in entry and "contribution" in entry