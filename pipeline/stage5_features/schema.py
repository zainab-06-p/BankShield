"""Versioned feature contract shared by extraction, datasets and inference.

Missing comparisons use zero plus an explicit availability mask. A zero with
a zero mask is unobserved, never evidence that a comparison found no changes.
Schema v2 intentionally invalidates the legacy 52-column models.
"""
import hashlib
import json

import numpy as np

SCHEMA_VERSION = "2.0"
CLASSES = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]
FEATURE_NAMES = [
    "perm_read_sms", "perm_receive_sms", "perm_send_sms", "perm_accessibility",
    "perm_device_admin", "perm_system_alert", "perm_record_audio",
    "perm_read_contacts", "perm_read_call_log", "perm_camera",
    "perm_get_accounts", "perm_boot_completed", "cert_self_signed",
    "cert_validity_days", "cert_is_debug", "cert_not_psb", "cert_days_since_issued",
    "manifest_exported_count", "manifest_exported_receivers",
    "manifest_exported_services", "manifest_sms_filter", "manifest_boot_filter",
    "manifest_allow_backup", "manifest_min_sdk", "manifest_target_sdk",
    "str_ip_count", "str_url_count", "str_otp_regex", "str_banking_keywords",
    "str_suspicious_cmds", "str_base64_payload", "str_suspicious_urls", "str_has_ips",
    "twin_matched", "twin_ui_similarity", "twin_cert_score", "twin_perm_delta",
    "twin_injected_classes", "twin_c2_servers", "twin_visual_clone",
    "dyn_network_calls", "dyn_c2_count", "dyn_data_exfiltrated", "dyn_overlay",
    "dyn_otp_apis", "dyn_imsi_theft", "dyn_clipboard", "dyn_shell_exec",
    "dyn_dex_load", "dyn_audio_recording", "dyn_foreign_ips", "dyn_data_sent_kb",
    "twin_available", "twin_cert_available", "twin_manifest_available",
    "twin_code_available", "twin_ui_available", "twin_network_available",
    "dynamic_available",
]
N_FEATURES = len(FEATURE_NAMES)
NORMALIZERS = {
    "cert_validity_days": 36500, "cert_days_since_issued": 3650,
    "manifest_exported_count": 10, "manifest_exported_receivers": 5,
    "manifest_exported_services": 5, "manifest_min_sdk": 35, "manifest_target_sdk": 35,
    "str_ip_count": 10, "str_url_count": 20, "str_banking_keywords": 20,
    "str_suspicious_cmds": 5, "twin_ui_similarity": 100, "twin_cert_score": 35,
    "twin_perm_delta": 5, "twin_injected_classes": 10, "twin_c2_servers": 5,
    "dyn_network_calls": 50, "dyn_c2_count": 10, "dyn_otp_apis": 5,
    "dyn_foreign_ips": 10, "dyn_data_sent_kb": 1000,
}
MASKS = {
    "twin_available": ["twin_matched"],
    "twin_cert_available": ["cert_not_psb", "twin_cert_score"],
    "twin_manifest_available": ["twin_perm_delta"],
    "twin_code_available": ["twin_injected_classes"],
    "twin_ui_available": ["twin_ui_similarity", "twin_visual_clone"],
    "twin_network_available": ["twin_c2_servers"],
    "dynamic_available": [n for n in FEATURE_NAMES if n.startswith("dyn_")],
}
DESCRIPTIONS = {
    "cert_not_psb": "Legacy name: observed reference certificate mismatch only",
    "twin_matched": "Reference comparison performed for an identified candidate; not a malware verdict",
    "twin_cert_score": "Observed certificate comparison score / 35",
    "twin_c2_servers": "Legacy name: added endpoints flagged by local heuristics, NOT confirmed C2",
    "twin_visual_clone": "High resource similarity, NOT proof of malicious cloning",
    "twin_available": "At least one reference comparison completed; partial coverage has per-level masks",
    "dynamic_available": "Sandbox measurements supplied successfully, independent of their values",
}


def schema_metadata():
    specs = []
    for name in FEATURE_NAMES:
        mask = next((m for m, names in MASKS.items() if name in names), None)
        specs.append({
            "name": name, "dtype": "float32", "range": [0, 1],
            "kind": "normalized_measurement" if name in NORMALIZERS else "binary",
            "normalization": "clamp((raw-offset)/cap,0,1)",
            "cap": NORMALIZERS.get(name, 1),
            "offset": 1 if name in ("manifest_min_sdk", "manifest_target_sdk") else 0,
            "missing": "zero_with_mask" if mask else "zero_unobserved_or_absent",
            "availability": mask, "description": DESCRIPTIONS.get(name, name),
        })
    return {"version": SCHEMA_VERSION, "features": specs,
            "sdk_missing_defaults": {"manifest_min_sdk": 21, "manifest_target_sdk": 33}}


SCHEMA_HASH = hashlib.sha256(json.dumps(schema_metadata(), sort_keys=True).encode()).hexdigest()


def has_current_schema(bundle):
    return (isinstance(bundle, dict) and bundle.get("schema_hash") == SCHEMA_HASH
            and bundle.get("schema_version") == SCHEMA_VERSION
            and bundle.get("feature_names") == FEATURE_NAMES)


def validate_feature_vector(vec):
    vec = np.asarray(vec)
    # Explicit raises remain active when Python runs with -O.
    if vec.shape != (N_FEATURES,):
        raise AssertionError(f"Expected {N_FEATURES} features, got {vec.shape}")
    if not np.isfinite(vec).all() or not ((vec >= 0) & (vec <= 1)).all():
        raise AssertionError("Features must be finite and in [0, 1]")
    values = dict(zip(FEATURE_NAMES, vec))
    for name, value in values.items():
        if name not in NORMALIZERS and value not in (0, 1):
            raise AssertionError(f"{name} must be binary")
    for mask, names in MASKS.items():
        if values[mask] not in (0, 1):
            raise AssertionError(f"{mask} must be binary")
        if values[mask] == 0 and any(values[n] != 0 for n in names):
            raise AssertionError(f"Unobserved measurements must be zero: {mask}")
    available = any(values[m] for m in MASKS if m.startswith("twin_") and m != "twin_available")
    if bool(values["twin_available"]) != available:
        raise AssertionError("twin_available must match completed comparison masks")
    return True
