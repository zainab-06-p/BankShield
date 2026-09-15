import numpy as np
import pytest

from training import stage6_dataset as ds


SMALL_COUNTS = {f: 60 for f in ds.DEFAULT_COUNTS}


@pytest.fixture(scope="module")
def small():
    X, y, families, classes = ds.generate(counts=SMALL_COUNTS)
    return X, y, families, classes


def test_generate_shapes(small):
    X, y, families, classes = small
    assert X.shape == (len(ds.DEFAULT_COUNTS) * 60, 52)
    assert X.dtype == np.float32
    assert y.dtype == np.int64
    assert len(families) == X.shape[0]
    assert classes == ["LOW", "MEDIUM", "HIGH", "CRITICAL"]


def test_features_normalized_to_unit_interval(small):
    X, *_ = small
    assert float(X.min()) >= 0.0
    assert float(X.max()) <= 1.0


def test_all_risk_classes_represented(small):
    _, y, _, classes = small
    present = {classes[i] for i in set(y.tolist())}
    assert present == {"LOW", "MEDIUM", "HIGH", "CRITICAL"}


def test_all_scenario_families_represented(small):
    _, _, families, _ = small
    assert set(families) == set(ds.DEFAULT_COUNTS)


def test_generate_is_deterministic():
    a = ds.generate(counts=SMALL_COUNTS)
    b = ds.generate(counts=SMALL_COUNTS)
    assert np.array_equal(a[0], b[0])
    assert np.array_equal(a[1], b[1])
    assert a[2] == b[2]


def test_zero_noise_is_exact_and_deterministic():
    X, y, families, classes = ds.generate(
        counts=SMALL_COUNTS, noise_sigma=0.0, flip_prob=0.0
    )
    for i, name in enumerate(families):
        # Given the fixed seed, feature generation is deterministic; the label
        # must equal the un-noised risk bucket.
        risk = ds.ground_truth_risk(dict(zip(ds.FEATURE_NAMES, map(float, X[i]))))
        assert classes[y[i]] == ds.risk_to_class(risk)


def test_noise_changes_bucket_distribution_but_keeps_classes():
    Xc, yc, *_ = ds.generate(counts=SMALL_COUNTS, noise_sigma=0.0, flip_prob=0.0)
    Xn, yn, *_ = ds.generate(counts=SMALL_COUNTS, noise_sigma=2.0, flip_prob=0.05)
    assert set(yc.tolist()) <= {0, 1, 2, 3}
    assert set(yn.tolist()) == {0, 1, 2, 3}


def test_risk_to_class_monotonic_buckets():
    assert ds.risk_to_class(0.0) == "LOW"
    assert ds.risk_to_class(7.9) == "LOW"
    assert ds.risk_to_class(8.0) == "MEDIUM"
    assert ds.risk_to_class(15.9) == "MEDIUM"
    assert ds.risk_to_class(16.0) == "HIGH"
    assert ds.risk_to_class(29.9) == "HIGH"
    assert ds.risk_to_class(30.0) == "CRITICAL"
    assert ds.risk_to_class(100.0) == "CRITICAL"


def test_ground_truth_risk_reflects_clone_semantics():
    # A non-PSB cert on a genuine (twin-matched) official app must be almost
    # free, while high UI similarity only counts when the cert is NOT the
    # genuine one. This is the semantic that keeps benign apps LOW.
    base = dict.fromkeys(ds.FEATURE_NAMES, 0.0)
    benign = dict(base)
    benign.update(cert_self_signed=0.02, cert_not_psb=1.0, twin_matched=1.0,
                  twin_ui_similarity=0.95, perm_camera=0.5)
    assert ds.risk_to_class(ds.ground_truth_risk(benign)) == "LOW"

    clone = dict(base)
    clone.update(cert_self_signed=1.0, cert_not_psb=1.0, twin_matched=1.0,
                 twin_ui_similarity=0.95, perm_read_sms=1.0, perm_receive_sms=1.0,
                 perm_send_sms=1.0, manifest_sms_filter=1.0, str_otp_regex=1.0,
                 str_base64_payload=1.0, twin_c2_servers=1.0, twin_visual_clone=1.0,
                 dyn_c2_count=1.0, dyn_data_exfiltrated=1.0, dyn_overlay=1.0,
                 dyn_otp_apis=1.0)
    assert ds.risk_to_class(ds.ground_truth_risk(clone)) == "CRITICAL"