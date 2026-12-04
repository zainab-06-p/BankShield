import json

import numpy as np
import pytest

from pipeline.stage5_features.extractor import FeatureExtractor
from pipeline.stage5_features.schema import FEATURE_NAMES, SCHEMA_HASH, SCHEMA_VERSION
from pipeline.stage6_ml.predictor import (
    ModelUnavailableError,
    _to_matrix,
    load_ensemble,
    model_feature_names,
)


def test_model_may_declare_an_ordered_subset_of_the_schema():
    """A model trained before the schema extension still consumes its columns."""
    subset = list(FEATURE_NAMES[:52])
    assert model_feature_names({"feature_names": subset}) == subset


def test_full_schema_contract_is_accepted():
    assert model_feature_names({"feature_names": list(FEATURE_NAMES)}) == list(FEATURE_NAMES)


def test_unknown_feature_name_is_rejected():
    with pytest.raises(ModelUnavailableError, match="not part of the current Stage 5 schema"):
        model_feature_names({"feature_names": ["perm_read_sms", "not_a_real_feature"]})


def test_out_of_order_subset_is_rejected():
    with pytest.raises(ModelUnavailableError, match="ordered subset"):
        model_feature_names({"feature_names": [FEATURE_NAMES[1], FEATURE_NAMES[0]]})


def test_subset_vector_selects_the_declared_columns():
    vector = FeatureExtractor().extract()
    vector[FEATURE_NAMES.index("perm_read_sms")] = 1.0
    subset = ["perm_read_sms", "perm_accessibility"]
    matrix = _to_matrix(vector, subset)
    assert matrix.shape == (1, 2)
    assert matrix[0, 0] == 1.0 and matrix[0, 1] == 0.0


def test_missing_feature_names_defaults_to_the_full_schema():
    assert model_feature_names({}) == list(FEATURE_NAMES)


def _subset_metadata(**overrides):
    metadata = {
        "model_version": "v9.9",
        "classes": ["LOW", "MEDIUM", "HIGH", "CRITICAL"],
        "feature_names": list(FEATURE_NAMES[:52]),
        "n_features": 52,
        "subset_of_schema": {"schema_hash": SCHEMA_HASH, "schema_version": SCHEMA_VERSION},
        "dataset_kind": "synthetic_benchmark",
        "deployment_eligible": True,
        "decision_policy": {"malicious_threshold": 0.5},
        "calibration": {"method": "sigmoid"},
    }
    metadata.update(overrides)
    return metadata


def test_subset_model_tied_to_an_older_schema_is_rejected(tmp_path):
    metadata = _subset_metadata(subset_of_schema={"schema_hash": "stale"})
    (tmp_path / "model_metadata.json").write_text(json.dumps(metadata))
    with pytest.raises(ModelUnavailableError, match="older feature schema"):
        load_ensemble(tmp_path)


def test_unknown_dataset_kind_is_rejected(tmp_path):
    metadata = _subset_metadata(dataset_kind="synthetic_fixture")
    (tmp_path / "model_metadata.json").write_text(json.dumps(metadata))
    with pytest.raises(ModelUnavailableError, match="Synthetic"):
        load_ensemble(tmp_path)


def test_metadata_without_a_decision_policy_is_rejected(tmp_path):
    metadata = _subset_metadata(decision_policy=None)
    (tmp_path / "model_metadata.json").write_text(json.dumps(metadata))
    with pytest.raises(ModelUnavailableError, match="decision policy"):
        load_ensemble(tmp_path)
