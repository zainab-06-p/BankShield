from pipeline.stage2_static.permission_analyzer import classify_permissions


def test_empty_permissions():
    result = classify_permissions([])
    assert result["CRITICAL"] == []
    assert result["risk_summary"]["critical_count"] == 0
    assert result["risk_summary"]["overall_risk"] == "LOW"


def test_critical_permission_flagged():
    result = classify_permissions(["android.permission.READ_SMS"])
    assert result["risk_summary"]["critical_count"] == 1
    assert result["risk_summary"]["overall_risk"] == "CRITICAL"


def test_multiple_high_is_high_risk():
    perms = [
        "android.permission.RECORD_AUDIO",
        "android.permission.READ_CONTACTS",
        "android.permission.VIBRATE",
    ]
    result = classify_permissions(perms)
    assert len(result["HIGH"]) == 2
    assert result["risk_summary"]["overall_risk"] == "HIGH"


def test_single_high_is_medium_risk():
    result = classify_permissions(["android.permission.CAMERA", "android.permission.VIBRATE"])
    assert len(result["HIGH"]) == 0
    assert len(result["MEDIUM"]) == 1
    assert result["risk_summary"]["overall_risk"] == "MEDIUM"


def test_unknown_permission_bucketed():
    result = classify_permissions(["com.example.EVIL_PERMISSION"])
    assert "com.example.EVIL_PERMISSION" in result["UNKNOWN"]
    assert result["risk_summary"]["overall_risk"] == "LOW"
