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
