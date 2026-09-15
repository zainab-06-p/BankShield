from pipeline.stage3_twin.manifest_diff import ManifestDiffer

REAL_PERMS = ["android.permission.INTERNET", "android.permission.CAMERA"]


def _static(pkg="com.bankofindia.BOIMobile", perms=None, exported=None):
    return {
        "manifest": {
            "package_name": pkg,
            "permissions": perms or [],
            "exported_components": exported or [],
        }
    }


def test_no_delta_is_benign():
    candidate = {"package_name": "com.bankofindia.BOIMobile", "permissions": REAL_PERMS}
    result = ManifestDiffer().diff(_static(perms=REAL_PERMS), candidate)
    assert result["permissions_added"] == []
    assert result["critical_permissions_injected"] == []
    assert result["level_score"] == 0


def test_critical_sms_injection_detected():
    suspicious = REAL_PERMS + ["android.permission.READ_SMS", "android.permission.RECEIVE_SMS"]
    candidate = {"package_name": "com.bankofindia.BOIMobile", "permissions": REAL_PERMS}
    result = ManifestDiffer().diff(_static(perms=suspicious), candidate)
    assert "android.permission.READ_SMS" in result["permissions_added"]
    assert "android.permission.READ_SMS" in result["critical_permissions_injected"]
    assert result["level_score"] >= 30


def test_typosquat_detected():
    candidate = {"package_name": "com.bankofindia.BOIMobile", "permissions": REAL_PERMS}
    result = ManifestDiffer().diff(_static(pkg="com.bankofinida.BOIMobile", perms=REAL_PERMS), candidate)
    assert result["typosquat_detected"] is True
    assert result["package_name_match"] is False
    assert result["level_score"] > 0


def test_new_exported_receiver_surfaces():
    exported = [{"name": ".SmsIntercept", "type": "receiver", "exported": True, "permission": None}]
    candidate = {"package_name": "com.bankofindia.BOIMobile", "permissions": REAL_PERMS}
    result = ManifestDiffer().diff(_static(perms=REAL_PERMS, exported=exported), candidate)
    assert ".SmsIntercept" in result["new_exported_receivers"]
