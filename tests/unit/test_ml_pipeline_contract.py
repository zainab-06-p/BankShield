import pytest

from backend.worker.pipeline import run_stage5_features, run_stage6_ml
from pipeline.stage5_features.schema import FEATURE_NAMES, SCHEMA_HASH


def test_pipeline_persists_schema_and_scores_with_the_shipped_model():
    features = run_stage5_features({"manifest": {"package_name": "test.app"}}, {"status": "NO_MATCH"})
    assert features["feature_names"] == FEATURE_NAMES
    assert features["schema_hash"] == SCHEMA_HASH
    result = run_stage6_ml(features)
    assert result["status"] == "COMPLETED"
    # The shipped model is deployment eligible, so the pipeline must score with
    # it rather than falling back to the heuristic, and must say which path ran.
    assert result["method"] == "stacked_ensemble"
    assert result["confidence_kind"] == "sigmoid_calibrated_probability"
    assert result["model_version"]
    assert result["fallback_reason"] is None
    assert result["review_required"] is False
    assert result["explanation"]["top_features"], "model verdict must be explained"


def test_same_width_feature_reordering_is_rejected_by_pipeline():
    features = run_stage5_features({}, {})
    features["feature_names"] = FEATURE_NAMES[::-1]
    with pytest.raises(ValueError, match="schema mismatch"):
        run_stage6_ml(features)
