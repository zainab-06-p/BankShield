import pytest

from pipeline.stage3_twin.scorer import TwinScorer


def _level(level_score, c2_confirmed=False, ui_sim=0.0, injected=None):
    return {
        "status": "COMPLETED",
        "level_score": level_score,
        "c2_confirmed": c2_confirmed,
        "ui_similarity_score": ui_sim,
        "injected_classes": injected or [],
        "injected_endpoints": [],
    }


def test_weighted_fusion_with_c2_bonus():
    candidate = {"bank": "Bank of India", "package_name": "com.bankofindia.BOIMobile", "app_name": "BOI Mobile"}
    results = {
        "L1": _level(100),        # cert mismatch
        "L2": _level(100),        # manifest delta
        "L3": _level(100, injected=["com.evil.X"]),
        "L4": _level(0, ui_sim=90.0),
        "L5": _level(100, c2_confirmed=True),
    }
    report = TwinScorer().compute(results, candidate)
    # 100*0.35 + 100*0.22 + 100*0.28 + 0 + 100*0.05 = 90, +10 C2 bonus = 100
    assert report["tamper_risk_score"] == 100
    assert report["risk_classification"] == "CRITICAL"
    assert report["c2_confirmed"] is True


def test_classification_thresholds():
    candidate = {"bank": "X", "package_name": "x", "app_name": "X"}
    scorer = TwinScorer()
    low = scorer.compute({"L1": _level(0), "L2": _level(0), "L3": _level(0), "L4": _level(0), "L5": _level(0)}, candidate)
    assert low["risk_classification"] == "LOW"

    high = scorer.compute({"L1": _level(90), "L2": _level(90), "L3": _level(90), "L4": _level(0), "L5": _level(0)}, candidate)
    # 90*0.85 = 76.5 -> HIGH
    assert high["risk_classification"] == "HIGH"


def test_twin_similarity_surfaces():
    candidate = {"bank": "X", "package_name": "x", "app_name": "X"}
    report = TwinScorer().compute(
        {"L1": _level(0), "L2": _level(0), "L3": _level(0), "L4": _level(0, ui_sim=94.2), "L5": _level(0)},
        candidate,
    )
    assert report["twin_similarity_score"] == 94.2


def test_resigned_exact_package_floored_at_high():
    candidate = {
        "bank": "IDBI Bank",
        "package_name": "com.snapwork.IDBI",
        "app_name": "IDBI Bank Mobile Banking",
        "_match_type": "exact",
    }
    results = {
        "L1": {"status": "MISMATCH", "match": False, "level_score": 100,
               "score_contribution": 35, "known_malicious_cert": False},
        "L2": _level(0),
        "L3": _level(0),
        "L4": {"status": "NO_REFERENCE", "level_score": 0, "ui_similarity_score": 0},
        "L5": {"status": "NO_REFERENCE", "level_score": 0},
    }
    report = TwinScorer().compute(results, candidate)
    assert report["tamper_risk_score"] == 65
    assert report["risk_classification"] == "HIGH"
    assert "re-signed" in report["scorer_note"]


@pytest.mark.parametrize(
    "match_type,phrase",
    [("typosquat", "impersonates"), ("code_clone", "byte-identical")],
)
def test_resigned_impersonation_floored_at_high(match_type, phrase):
    """A look-alike name, or the bank's own code under a new name, is a clone."""
    candidate = {
        "bank": "State Bank of India",
        "package_name": "com.sbi.lotusintouch",
        "app_name": "YONO SBI",
        "_match_type": match_type,
    }
    results = {
        "L1": {"status": "MISMATCH", "match": False, "level_score": 100,
               "score_contribution": 35, "known_malicious_cert": False},
        # L2 remains NO_REFERENCE on a placeholder registry entry, so the floor
        # must not depend on manifest-diff evidence.
        "L2": {"status": "NO_REFERENCE", "level_score": 0},
        "L3": {"status": "NO_REFERENCE", "level_score": 0},
        "L4": {"status": "UNAVAILABLE", "level_score": 0, "ui_similarity_score": 0},
        "L5": {"status": "NO_REFERENCE", "level_score": 0},
    }
    report = TwinScorer().compute(results, candidate)
    assert report["tamper_risk_score"] == 65
    assert report["risk_classification"] == "HIGH"
    assert phrase in report["scorer_note"]


def test_resigned_clone_with_injected_code_is_critical():
    candidate = {
        "bank": "IDBI Bank",
        "package_name": "com.snapwork.IDBI",
        "app_name": "IDBI Bank Mobile Banking",
        "_match_type": "exact",
    }
    results = {
        "L1": {"status": "MISMATCH", "match": False, "level_score": 100,
               "score_contribution": 35, "known_malicious_cert": False},
        "L2": _level(0, injected=["com.evil.A"]),
        "L3": {"status": "COMPLETED", "level_score": 50,
               "injected_classes": ["com.evil.A"], "injected_classes_total": 40},
        "L4": {"status": "NO_REFERENCE", "level_score": 0, "ui_similarity_score": 0},
        "L5": {"status": "NO_REFERENCE", "level_score": 0},
    }
    report = TwinScorer().compute(results, candidate)
    assert report["tamper_risk_score"] >= 85
    assert report["risk_classification"] == "CRITICAL"


def test_code_similarity_used_when_ui_unmeasured():
    candidate = {"bank": "X", "package_name": "x", "app_name": "X"}
    results = {
        "L1": {"status": "MISMATCH", "match": False, "level_score": 100,
               "score_contribution": 35, "known_malicious_cert": False},
        "L2": _level(0),
        "L3": {"status": "COMPLETED", "level_score": 0,
               "class_similarity_score": 99.5, "injected_classes": []},
        "L4": {"status": "NO_REFERENCE", "level_score": 0, "ui_similarity_score": 0},
        "L5": {"status": "NO_REFERENCE", "level_score": 0},
    }
    report = TwinScorer().compute(results, candidate)
    assert report["twin_similarity_score"] == 99.5
