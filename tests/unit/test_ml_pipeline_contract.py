import pytest

from backend.worker.pipeline import run_stage5_features, run_stage6_ml
from pipeline.stage5_features.schema import FEATURE_NAMES, SCHEMA_HASH


def test_pipeline_persists_schema_and_discloses_legacy_model_fallback():
    features = run_stage5_features({"manifest": {"package_name": "test.app"}}, {"status": "NO_MATCH"})
    assert features["feature_names"] == FEATURE_NAMES
    assert features["schema_hash"] == SCHEMA_HASH
    result = run_stage6_ml(features)
    assert result["status"] == "COMPLETED"
    assert result["confidence_kind"] == "uncalibrated_heuristic"
    assert result["review_required"] is True
    assert result["fallback_reason"]
    assert "explanation" not in result


def test_same_width_feature_reordering_is_rejected_by_pipeline():
    features = run_stage5_features({}, {})
    features["feature_names"] = FEATURE_NAMES[::-1]
    with pytest.raises(ValueError, match="schema mismatch"):
        run_stage6_ml(features)
