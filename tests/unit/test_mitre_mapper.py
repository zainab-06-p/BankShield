from pipeline.stage7_genai.mitre_mapper import map_techniques, technique_ids


def _static(perms=None, cert=None, intent_filters=None):
    return {
        "permissions": {
            "CRITICAL": perms or [],
            "HIGH": [],
            "MEDIUM": [],
            "LOW": [],
        },
        "certificate": cert or {},
        "manifest": {"intent_filters": intent_filters or []},
    }


def test_sms_permission_maps_to_capture_sms():
    static = _static(perms=["android.permission.READ_SMS"])
    techniques = map_techniques(static, {})
    assert technique_ids(techniques) == ["T1412"]
    assert techniques[0]["name"] == "Capture SMS Messages"


def test_accessibility_and_overlay_permissions():
    static = _static(perms=[
        "android.permission.BIND_ACCESSIBILITY_SERVICE",
        "android.permission.SYSTEM_ALERT_WINDOW",
    ])
    techniques = map_techniques(static, {})
    ids = technique_ids(techniques)
    assert "T1417" in ids  # Input Capture
    assert "T1416" in ids  # Input Prompt


def test_self_signed_cert_maps_to_masquerade():
    static = _static(cert={"is_self_signed": True})
    techniques = map_techniques(static, {})
    assert technique_ids(techniques) == ["T1444"]


def test_c2_servers_map_to_application_layer_protocol():
    static = _static(cert={"is_self_signed": False})
    twin = {"c2_servers": ["malicious.example.com:443"]}
    techniques = map_techniques(static, twin)
    assert "T1437" in technique_ids(techniques)


def test_visual_clone_dedupes_with_self_signed():
    static = _static(cert={"is_self_signed": True})
    twin = {
        "levels": {"L4": {"classification": "CONFIRMED_VISUAL_CLONE"}},
    }
    techniques = map_techniques(static, twin)
    # Both signals map to T1444 — must appear exactly once.
    assert technique_ids(techniques) == ["T1444"]


def test_injected_dex_loader_maps_to_download_new_code():
    static = _static(cert={"is_self_signed": False})
    twin = {"injected_classes": ["com.evil.DexClassLoaderWrapper"]}
    techniques = map_techniques(static, twin)
    assert "T1407" in technique_ids(techniques)


def test_benign_app_maps_to_nothing():
    static = _static(
        perms=["android.permission.INTERNET"],
        cert={"is_self_signed": False},
    )
    assert map_techniques(static, {}) == []


def test_dynamic_overlay_maps_to_input_prompt():
    static = _static(cert={"is_self_signed": False})
    dynamic = {"overlay_detected": True}
    techniques = map_techniques(static, {}, dynamic)
    assert technique_ids(techniques) == ["T1416"]


def test_duplicate_permissions_are_deduped():
    static = _static(perms=[
        "android.permission.READ_SMS",
        "android.permission.RECEIVE_SMS",
    ])
    techniques = map_techniques(static, {})
    assert technique_ids(techniques) == ["T1412"]


def test_empty_inputs_are_safe():
    assert map_techniques({}, {}) == []
    assert map_techniques(None, None, None) == []
