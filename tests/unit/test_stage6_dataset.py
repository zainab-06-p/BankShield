import numpy as np

from pipeline.stage5_features.extractor import FeatureExtractor
from pipeline.stage5_features.schema import FEATURE_NAMES, N_FEATURES, validate_feature_vector
from training.stage6_dataset import DEFAULT_COUNTS, fixture_records, generate


def test_fixtures_use_production_extractor_and_explicit_labels():
    counts = {f: 12 for f in DEFAULT_COUNTS}
    X, y, families, classes = generate(counts)
    rows = fixture_records(counts)
    assert X.shape == (len(rows), N_FEATURES)
    assert X.dtype == np.float32
    assert set(y) == {0, 1, 2, 3}
    for i, row in enumerate(rows):
        assert row["label_source"] == "synthetic"
        assert classes[y[i]] == row["label"]
        assert families[i] == row["scenario_family"]
        assert np.array_equal(X[i], FeatureExtractor().extract(row["static"], row["twin"], row["dynamic"]))
        validate_feature_vector(X[i])
    assert np.array_equal(X, generate(counts)[0])


def test_hard_negatives_do_not_get_relabelled_from_permissions():
    X, y, _, _ = generate({"benign_many_permissions": 60})
    assert np.all(y == 0)
    assert np.all(X[:, FEATURE_NAMES.index("perm_read_sms")] == 1)
    assert set(X[:, FEATURE_NAMES.index("twin_available")]) == {0, 1}
    assert set(X[:, FEATURE_NAMES.index("dynamic_available")]) == {0, 1}
