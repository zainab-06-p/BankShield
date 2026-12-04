import json

import numpy as np
import pytest

from pipeline.stage5_features.extractor import FeatureExtractor
from pipeline.stage5_features.schema import FEATURE_NAMES, SCHEMA_HASH, SCHEMA_VERSION, validate_feature_vector
from pipeline.stage6_ml.predictor import ModelUnavailableError, load_ensemble, rule_based_predict
from pipeline.stage6_ml.decision import apply_policy
from training.evaluation import connected_groups, metrics, partition, select_policy
from training.golden_set import load_golden_set
from training.stage6_dataset import fixture_records


def test_missing_reference_is_distinct_from_compared_genuine_and_mismatch():
    extractor = FeatureExtractor()
    missing = extractor.extract_dict(twin={"status": "MATCHED", "levels": {"L1": {"status": "NO_REFERENCE", "score_contribution": 35}}})
    genuine = extractor.extract_dict(twin={"levels": {"L1": {"status": "MATCH", "match": True}}})
    mismatch = extractor.extract_dict(twin={"levels": {"L1": {"status": "MISMATCH", "match": False, "score_contribution": 35}}})
    assert missing["twin_available"] == missing["twin_cert_score"] == 0
    assert genuine["twin_available"] == 1 and genuine["cert_not_psb"] == 0
    assert mismatch["twin_available"] == mismatch["cert_not_psb"] == mismatch["twin_cert_score"] == 1
    assert genuine["twin_ui_available"] == 0


def test_no_reference_cannot_inject_code_network_or_ui_features():
    levels = {k: {"status": "NO_REFERENCE", "injected_classes_total": 99,
                  "critical_permissions_injected": ["READ_SMS"], "ui_similarity_score": 100,
                  "classification": "CONFIRMED_VISUAL_CLONE", "injected_endpoints": [{"suspicious": True}]}
              for k in ("L2", "L3", "L4", "L5")}
    result = FeatureExtractor().extract_dict(twin={"levels": levels, "c2_servers": ["x"], "injected_classes": ["x"]})
    assert all(result[n] == 0 for n in FEATURE_NAMES if n.startswith("twin_"))


def test_disabled_dynamic_is_missing_not_measured_clean():
    extractor = FeatureExtractor()
    disabled = extractor.extract_dict(dynamic={"status": "FAILED", "data_exfiltrated": True})
    clean = extractor.extract_dict(dynamic={"status": "COMPLETED", "data_exfiltrated": False})
    assert disabled["dynamic_available"] == disabled["dyn_data_exfiltrated"] == 0
    assert clean["dynamic_available"] == 1 and clean["dyn_data_exfiltrated"] == 0


def test_validation_rejects_unobserved_nonzero_measurements():
    v = FeatureExtractor().extract()
    v[FEATURE_NAMES.index("twin_c2_servers")] = 1
    with pytest.raises(AssertionError, match="Unobserved"):
        validate_feature_vector(v)


def test_sensitive_permissions_alone_cannot_produce_malware_verdict():
    v = FeatureExtractor().extract()
    for i, name in enumerate(FEATURE_NAMES):
        if name.startswith("perm_"):
            v[i] = 1
    result = rule_based_predict(v)
    assert result["risk_class"] in ("LOW", "MEDIUM")
    assert result["confidence_kind"] == "uncalibrated_heuristic"


def test_real_bank_sms_permissions_are_not_a_trojan_verdict():
    from pipeline.stage2_static.permission_analyzer import classify_permissions

    perms = ["android.permission.READ_SMS", "android.permission.RECEIVE_SMS",
             "android.permission.READ_CONTACTS", "android.permission.CAMERA",
             "android.permission.INTERNET"]
    static = {"permissions": classify_permissions(perms),
              "certificate": {"is_self_signed": False, "is_debug_cert": False},
              "manifest": {"package_name": "com.sbi.lotus"}}
    result = rule_based_predict(FeatureExtractor().extract(static=static))
    assert result["risk_class"] == "LOW"


def test_corroborated_clone_evidence_is_not_capped_at_medium():
    from pipeline.stage2_static.permission_analyzer import classify_permissions

    perms = ["android.permission.READ_SMS", "android.permission.RECEIVE_SMS",
             "android.permission.SEND_SMS", "android.permission.BIND_ACCESSIBILITY_SERVICE",
             "android.permission.SYSTEM_ALERT_WINDOW"]
    static = {"permissions": classify_permissions(perms),
              "certificate": {"is_self_signed": True, "is_debug_cert": True},
              "manifest": {"package_name": "com.sbi.lotus"},
              "strings": {"findings": {"otp_regex": ["otp"], "base64_payload": ["payload"]},
                          "has_suspicious_urls": True}}
    result = rule_based_predict(FeatureExtractor().extract(static=static))
    assert result["risk_class"] in ("HIGH", "CRITICAL")


def test_matching_cert_cannot_suppress_observed_exfiltration():
    v = FeatureExtractor().extract(twin={"levels": {"L1": {"status": "MATCH", "match": True}}},
                                   dynamic={"status": "COMPLETED", "data_exfiltrated": True, "c2_connections_count": 1})
    assert rule_based_predict(v)["risk_class"] == "CRITICAL"


def test_union_groups_follow_transitive_connections():
    rows = [{"package_lineage": "a", "developer": "one"},
            {"package_lineage": "a", "developer": "two"},
            {"package_lineage": "b", "developer": "two"},
            {"package_lineage": "c", "developer": "three"}]
    groups = connected_groups(rows)
    assert groups[0] == groups[1] == groups[2] != groups[3]


def test_temporal_split_excludes_bridge_families_and_has_no_shared_identity():
    rows = [{"package_lineage": str(i), "developer": str(i), "first_seen": "2025-01-01" if i < 60 else "2026-08-01"}
            for i in range(80)]
    rows += [{"package_lineage": "0", "developer": "0", "first_seen": "2026-08-01"}]
    splits, groups, excluded = partition(rows, "2026-01-01")
    assert set(excluded) == {0, 80}
    assert set(splits["test"]) == set(range(60, 80))
    for left, li in splits.items():
        for right, ri in splits.items():
            if left != right:
                assert not set(groups[li]) & set(groups[ri])


def test_threshold_tradeoff_and_undefined_slice_metrics():
    p = np.array([[.1, .1, .4, .4], [.1, .1, .4, .4], [.01, .01, .08, .9], [.8, .1, .05, .05]])
    policy = select_policy([False, True, True, False], p, max_fpr=0, min_recall=.9)
    assert policy["validation_fpr"] == 0
    assert policy["validation_recall"] == .5
    assert policy["constraints_met"] is False
    pred = apply_policy(p, policy)
    assert pred[0] < 2 and pred[2] >= 2
    result = metrics(np.array([0, 0]), p[[0, 3]], pred[[0, 3]])
    assert result["false_positive_rate"] == 0
    assert result["false_negative_rate"] is None
    assert result["macro_roc_auc"] is None
    assert metrics(np.array([], dtype=int), p[:0], pred[:0])["status"] == "not_evaluated"


def test_synthetic_and_semantically_stale_models_rejected_before_deserialization(tmp_path):
    metadata = {"feature_names": FEATURE_NAMES, "classes": ["LOW", "MEDIUM", "HIGH", "CRITICAL"],
                "n_features": len(FEATURE_NAMES), "schema_hash": SCHEMA_HASH,
                "schema_version": SCHEMA_VERSION, "dataset_kind": "synthetic_fixture", "deployment_eligible": True}
    path = tmp_path / "model_metadata.json"
    path.write_text(json.dumps(metadata))
    with pytest.raises(ModelUnavailableError, match="Synthetic"):
        load_ensemble(tmp_path)
    metadata["schema_hash"] = "stale"
    path.write_text(json.dumps(metadata))
    with pytest.raises(ModelUnavailableError, match="semantics"):
        load_ensemble(tmp_path)


def test_golden_set_requires_independent_labels_schema_and_unique_apks(tmp_path):
    row = fixture_records({"benign_banking": 1})[0]
    row.update(analyst="reviewer", evidence="review log")
    path = tmp_path / "golden.jsonl"
    path.write_text(json.dumps(row))
    with pytest.raises(ValueError, match="analyst evidence"):
        load_golden_set(path)
    row["label_source"] = "analyst"
    path.write_text(json.dumps(row))
    X, y, records = load_golden_set(path)
    assert len(records) == len(X) == 1 and y[0] == 0
    path.write_text(json.dumps(row) + "\n" + json.dumps(row))
    with pytest.raises(ValueError, match="Duplicate"):
        load_golden_set(path)
