import numpy as np
import pytest

from pipeline.stage5_features.extractor import (
    FEATURE_NAMES,
    N_FEATURES,
    FeatureExtractor,
    validate_feature_vector,
)

N_PERMS = 12
N_CERT = 5
N_MANIFEST = 8
N_STRINGS = 8
N_TWIN = 7
N_DYNAMIC = 12


def test_total_feature_count_includes_availability():
    assert N_FEATURES == 59
    assert len(FEATURE_NAMES) == 59
    assert len(set(FEATURE_NAMES)) == 59


def _minimal_static():
    """A fully benign static bundle — everything neutral, no risk signals."""
    return {
        "manifest": {
            "package_name": "com.example.bank",
            "min_sdk": 21,
            "target_sdk": 33,
            "permissions": [],
            "exported_components": [],
            "intent_filters": [],
            "application_flags": {"allow_backup": False, "debuggable": False},
        },
        "permissions": {
            "CRITICAL": [], "HIGH": [], "MEDIUM": [], "LOW": [], "UNKNOWN": [],
        },
        "certificate": {
            "is_self_signed": False,
            "is_debug_cert": False,
            "validity_days": 36500,
            "days_since_issued": 0,
        },
        "strings": {
            "findings": {
                "ip_address": [], "url_http": [], "otp_regex": [],
                "banking_keywords": [], "suspicious_commands": [],
                "base64_payload": [],
            },
            "has_suspicious_urls": False,
            "has_ip_addresses": False,
        },
    }


def _benign_twin():
    return {
        "status": "NO_MATCH",
        "twin_similarity_score": 0,
        "injected_classes": [],
        "c2_servers": [],
        "levels": {},
    }


# ── Vector shape / validation ───────────────────────────────────────────────
def test_extract_returns_versioned_finite_vector():
    vec = FeatureExtractor().extract(_minimal_static(), _benign_twin())
    assert vec.shape == (N_FEATURES,)
    assert vec.dtype == np.float32
    assert not np.any(np.isnan(vec))
    assert not np.any(np.isinf(vec))
    assert np.all((vec >= 0) & (vec <= 1.0))


def test_validate_feature_vector_passes():
    vec = FeatureExtractor().extract(_minimal_static(), _benign_twin())
    assert validate_feature_vector(vec) is True


def test_validate_rejects_wrong_shape():
    with pytest.raises(AssertionError):
        validate_feature_vector(np.zeros(N_FEATURES - 1, dtype=np.float32))


def test_validate_rejects_nan():
    vec = np.zeros(N_FEATURES, dtype=np.float32)
    vec[0] = np.nan
    with pytest.raises(AssertionError):
        validate_feature_vector(vec)


def test_validate_rejects_out_of_range():
    vec = np.zeros(N_FEATURES, dtype=np.float32)
    vec[-1] = -0.5
    with pytest.raises(AssertionError):
        validate_feature_vector(vec)


# ── Empty / missing-stage robustness ─────────────────────────────────────────
def test_missing_stages_produce_valid_zero_vector():
    vec = FeatureExtractor().extract(None, None, None)
    assert vec.shape == (N_FEATURES,)
    validate_feature_vector(vec)
    # Nothing known/risky present: only conservative defaults survive.
    assert np.all(vec >= 0)


def test_extract_dict_labels_all_features():
    result = FeatureExtractor().extract_dict(_minimal_static(), _benign_twin())
    assert set(result.keys()) == set(FEATURE_NAMES)
    assert all(0.0 <= v <= 1.0 for v in result.values())


# ── Permission features ──────────────────────────────────────────────────────
def test_permission_detection_across_tiers():
    perms = {
        "CRITICAL": ["android.permission.READ_SMS", "android.permission.RECEIVE_SMS"],
        "HIGH": ["android.permission.SYSTEM_ALERT_WINDOW"],
        "MEDIUM": [],
        "LOW": [],
        "UNKNOWN": ["android.permission.QUERY_ALL_PACKAGES"],
    }
    static = _minimal_static()
    static["permissions"] = perms

    vec = FeatureExtractor().extract(static, _benign_twin())

    # READ_SMS + RECEIVE_SMS both set.
    assert vec[FEATURE_NAMES.index("perm_read_sms")] == 1.0
    assert vec[FEATURE_NAMES.index("perm_receive_sms")] == 1.0
    assert vec[FEATURE_NAMES.index("perm_send_sms")] == 0.0
    assert vec[FEATURE_NAMES.index("perm_accessibility")] == 0.0
    assert vec[FEATURE_NAMES.index("perm_device_admin")] == 0.0
    assert vec[FEATURE_NAMES.index("perm_system_alert")] == 1.0
    # Unknown-tier permissions are not treated as known-risky.
    assert vec[FEATURE_NAMES.index("perm_get_accounts")] == 0.0


# ── Certificate features ─────────────────────────────────────────────────────
def test_certificate_features_normalized():
    static = _minimal_static()
    static["certificate"] = {
        "is_self_signed": True,
        "is_debug_cert": True,
        "validity_days": 36500 * 3,   # capped at 1.0
        "days_since_issued": 3650 * 2,  # capped at 1.0
    }
    vec = FeatureExtractor().extract(static, _benign_twin())
    assert vec[FEATURE_NAMES.index("cert_self_signed")] == 1.0
    assert vec[FEATURE_NAMES.index("cert_is_debug")] == 1.0
    assert vec[FEATURE_NAMES.index("cert_validity_days")] == 1.0
    assert vec[FEATURE_NAMES.index("cert_days_since_issued")] == 1.0
    # Registry non-membership is not an observed certificate mismatch.
    assert vec[FEATURE_NAMES.index("cert_not_psb")] == 0.0


def test_cert_marked_psb_when_twin_cert_unchanged():
    static = _minimal_static()
    twin = {
        "status": "MATCHED",
        "twin_similarity_score": 95.0,
        "levels": {"L1": {"status": "MATCH", "match": True, "score_contribution": 0.0}},
    }
    vec = FeatureExtractor().extract(static, twin)
    assert vec[FEATURE_NAMES.index("cert_not_psb")] == 0.0


def test_cert_not_psb_when_twin_cert_mismatched():
    static = _minimal_static()
    twin = {
        "status": "MATCHED",
        "twin_similarity_score": 95.0,
        "levels": {"L1": {"status": "MISMATCH", "match": False, "score_contribution": 35.0}},
    }
    vec = FeatureExtractor().extract(static, twin)
    assert vec[FEATURE_NAMES.index("cert_not_psb")] == 1.0


def test_cert_error_bundle_is_handled_gracefully():
    # Stage 2 returns {"error": ..., "self_signed": True} when no cert exists.
    static = _minimal_static()
    static["certificate"] = {"error": "No signing certificate found", "self_signed": True}
    static.pop("permissions", None)
    vec = FeatureExtractor().extract(static, _benign_twin())
    validate_feature_vector(vec)


# ── Manifest features ────────────────────────────────────────────────────────
def test_manifest_features():
    exported = [
        {"name": ".Receiver", "type": "receiver", "exported": True},
        {"name": ".Receiver2", "type": "receiver", "exported": True},
        {"name": ".Service", "type": "service", "exported": True},
        {"name": ".Activity", "type": "activity", "exported": True},
        {"name": ".Activity2", "type": "activity", "exported": True},
    ]
    static = _minimal_static()
    static["manifest"].update({
        "exported_components": exported,
        "intent_filters": [
            "android.provider.Telephony.SMS_RECEIVED",
            "android.intent.action.BOOT_COMPLETED",
        ],
        "application_flags": {"allow_backup": True},
        "min_sdk": 1,
        "target_sdk": 36,
    })

    vec = FeatureExtractor().extract(static, _benign_twin())
    idx = {name: i for i, name in enumerate(FEATURE_NAMES)}

    assert vec[idx["manifest_exported_count"]] == pytest.approx(0.5)      # 5/10
    assert vec[idx["manifest_exported_receivers"]] == pytest.approx(0.4)  # 2/5
    assert vec[idx["manifest_exported_services"]] == pytest.approx(0.2)   # 1/5
    assert vec[idx["manifest_sms_filter"]] == 1.0
    assert vec[idx["manifest_boot_filter"]] == 1.0
    assert vec[idx["manifest_allow_backup"]] == 1.0
    assert vec[idx["manifest_min_sdk"]] == pytest.approx(0.0)      # clamped
    assert vec[idx["manifest_target_sdk"]] == pytest.approx(35 / 35)  # 1.0


# ── String / code features ───────────────────────────────────────────────────
def test_string_features():
    static = _minimal_static()
    static["strings"] = {
        "findings": {
            "ip_address": ["1.2.3.4", "5.6.7.8", "9.9.9.9"],
            "url_http": ["http://evil.example/x", "http://evil2.example/x"],
            "otp_regex": ["otp code 123456"],
            "banking_keywords": ["password", "cvv", "pin"],
            "suspicious_commands": ["su", "chmod 777"],
            "base64_payload": ["A" * 64],
        },
        "has_suspicious_urls": True,
        "has_ip_addresses": True,
    }
    vec = FeatureExtractor().extract(static, _benign_twin())
    idx = {name: i for i, name in enumerate(FEATURE_NAMES)}

    assert vec[idx["str_ip_count"]] == pytest.approx(0.3)          # 3/10
    assert vec[idx["str_url_count"]] == pytest.approx(0.1)         # 2/20
    assert vec[idx["str_otp_regex"]] == 1.0
    assert vec[idx["str_banking_keywords"]] == pytest.approx(0.15)  # 3/20
    assert vec[idx["str_suspicious_cmds"]] == pytest.approx(0.4)   # 2/5
    assert vec[idx["str_base64_payload"]] == 1.0
    assert vec[idx["str_suspicious_urls"]] == 1.0
    assert vec[idx["str_has_ips"]] == 1.0


# ── App twin features ────────────────────────────────────────────────────────
def _matched_twin():
    return {
        "status": "MATCHED",
        "matched_real_app": "BOI Mobile (com.bankofindia.BOIMobile)",
        "twin_similarity_score": 94.2,
        "injected_classes": ["com.evil.SmsInterceptor", "com.evil.Overlay"],
        "c2_servers": ["185.22.33.44"],
        "levels": {
            "L1": {"status": "MISMATCH", "match": False, "level_score": 100, "score_contribution": 35.0},
            "L2": {
                "status": "COMPLETED",
                "level_score": 100,
                "score_contribution": 22.0,
                "critical_permissions_injected": [
                    "android.permission.READ_SMS",
                    "android.permission.RECEIVE_SMS",
                ],
            },
            "L3": {"status": "COMPLETED", "injected_classes_total": 2},
            "L4": {"status": "COMPLETED", "ui_similarity_score": 94.2, "classification": "CONFIRMED_VISUAL_CLONE"},
            "L5": {"status": "COMPLETED", "injected_endpoints": [{"suspicious": True}]},
        },
    }


def test_twin_features():
    vec = FeatureExtractor().extract(_minimal_static(), _matched_twin())
    idx = {name: i for i, name in enumerate(FEATURE_NAMES)}

    assert vec[idx["twin_matched"]] == 1.0
    assert vec[idx["twin_ui_similarity"]] == pytest.approx(0.942)
    assert vec[idx["twin_cert_score"]] == pytest.approx(1.0)      # 35/35
    assert vec[idx["twin_perm_delta"]] == pytest.approx(0.4)      # 2/5
    assert vec[idx["twin_injected_classes"]] == pytest.approx(0.2)  # 2/10
    assert vec[idx["twin_c2_servers"]] == pytest.approx(0.2)      # 1/5
    assert vec[idx["twin_visual_clone"]] == 1.0


def test_no_match_twin_zeros():
    vec = FeatureExtractor().extract(_minimal_static(), _benign_twin())
    idx = {name: i for i, name in enumerate(FEATURE_NAMES)}
    for name in ("twin_matched", "twin_ui_similarity", "twin_cert_score",
                 "twin_perm_delta", "twin_injected_classes", "twin_c2_servers",
                 "twin_visual_clone"):
        assert vec[idx[name]] == 0.0


# ── Dynamic features ─────────────────────────────────────────────────────────
def test_dynamic_features_zero_when_disabled():
    vec = FeatureExtractor().extract(_minimal_static(), _benign_twin(), None)
    idx = {name: i for i, name in enumerate(FEATURE_NAMES)}
    for name in FEATURE_NAMES[N_FEATURES - N_DYNAMIC:]:
        assert vec[idx[name]] == 0.0


def test_dynamic_features_parsed_and_normalized():
    dynamic = {
        "network_calls_count": 100,       # capped at 50 -> 1.0
        "c2_connections_count": 5,        # 5/10
        "data_exfiltrated": True,
        "overlay_detected": False,
        "otp_theft_api_calls": 10,        # capped at 5 -> 1.0
        "imsi_theft_detected": True,
        "clipboard_sniff": 0,
        "shell_execution": 1,
        "dynamic_code_loading": 1,
        "audio_recording": 0,
        "foreign_ip_connections": 2,      # 2/10
        "data_sent_total_kb": 2000,       # capped at 1000 -> 1.0
    }
    vec = FeatureExtractor().extract(_minimal_static(), _benign_twin(), dynamic)
    idx = {name: i for i, name in enumerate(FEATURE_NAMES)}

    assert vec[idx["dyn_network_calls"]] == 1.0
    assert vec[idx["dyn_c2_count"]] == pytest.approx(0.5)
    assert vec[idx["dyn_data_exfiltrated"]] == 1.0
    assert vec[idx["dyn_overlay"]] == 0.0
    assert vec[idx["dyn_otp_apis"]] == 1.0
    assert vec[idx["dyn_imsi_theft"]] == 1.0
    assert vec[idx["dyn_clipboard"]] == 0.0
    assert vec[idx["dyn_shell_exec"]] == 1.0
    assert vec[idx["dyn_dex_load"]] == 1.0
    assert vec[idx["dyn_audio_recording"]] == 0.0
    assert vec[idx["dyn_foreign_ips"]] == pytest.approx(0.2)
    assert vec[idx["dyn_data_sent_kb"]] == 1.0


# ── End-to-end: malicious clone lights up the right features ────────────────
def test_malicious_clone_profile():
    static = _minimal_static()
    static["manifest"]["exported_components"] = [
        {"name": ".SmsReceiver", "type": "receiver", "exported": True},
    ]
    static["manifest"]["intent_filters"] = ["android.provider.Telephony.SMS_RECEIVED"]
    static["permissions"] = {
        "CRITICAL": ["android.permission.READ_SMS", "android.permission.RECEIVE_SMS",
                     "android.permission.SEND_SMS"],
        "HIGH": ["android.permission.SYSTEM_ALERT_WINDOW"],
        "MEDIUM": [], "LOW": [], "UNKNOWN": [],
    }
    static["certificate"] = {
        "is_self_signed": True, "is_debug_cert": True,
        "validity_days": 365, "days_since_issued": 90,
    }

    twin = {
        "status": "MATCHED",
        "twin_similarity_score": 100.0,
        "injected_classes": ["com.evil.SmsInterceptor", "com.evil.Overlay",
                             "com.evil.Exfil"],
        "c2_servers": ["185.22.33.44", "evil.xyz"],
        "levels": {
            "L1": {"status": "MISMATCH", "match": False, "score_contribution": 35.0},
            "L2": {"status": "COMPLETED", "critical_permissions_injected": ["android.permission.READ_SMS"]},
            "L3": {"status": "COMPLETED", "injected_classes_total": 3},
            "L4": {"status": "COMPLETED", "ui_similarity_score": 94.2, "classification": "CONFIRMED_VISUAL_CLONE"},
            "L5": {"status": "COMPLETED", "injected_endpoints": [{"suspicious": True}, {"suspicious": True}]},
        },
    }

    vec = FeatureExtractor().extract(static, twin)
    validate_feature_vector(vec)
    idx = {name: i for i, name in enumerate(FEATURE_NAMES)}

    # Every dangerous OTP/overlay pillar must be raised.
    assert vec[idx["perm_read_sms"]] == 1.0
    assert vec[idx["perm_receive_sms"]] == 1.0
    assert vec[idx["perm_send_sms"]] == 1.0
    assert vec[idx["perm_system_alert"]] == 1.0
    assert vec[idx["cert_self_signed"]] == 1.0
    assert vec[idx["cert_is_debug"]] == 1.0
    assert vec[idx["cert_not_psb"]] == 1.0
    assert vec[idx["manifest_sms_filter"]] == 1.0
    assert vec[idx["manifest_exported_receivers"]] == pytest.approx(0.2)
    assert vec[idx["twin_matched"]] == 1.0
    assert vec[idx["twin_cert_score"]] == 1.0
    assert vec[idx["twin_perm_delta"]] == pytest.approx(0.2)
    assert vec[idx["twin_injected_classes"]] == pytest.approx(0.3)
    assert vec[idx["twin_c2_servers"]] == pytest.approx(0.4)
    assert vec[idx["twin_visual_clone"]] == 1.0
