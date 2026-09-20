import numpy as np
import pytest

from pipeline.stage5_features.extractor import FeatureExtractor
from pipeline.stage5_features.schema import FEATURE_NAMES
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


def test_legacy_shipped_models_are_rejected():
    if not (predictor.MODEL_DIR / "model_metadata.json").exists():
        pytest.skip("No legacy artifacts")
    import json
    metadata = json.loads((predictor.MODEL_DIR / "model_metadata.json").read_text())
    if metadata.get("schema_version") == "2.0":
        pytest.skip("Legacy artifacts already replaced")
    with pytest.raises(predictor.ModelUnavailableError):
        predictor.load_ensemble()
