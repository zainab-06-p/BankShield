"""Stage 5 — Feature Extraction & Normalization.

Combines the outputs of Stages 2 (static analysis), 3 (app twin detection)
and 4 (supporting intelligence: dynamic behavior / VirusTotal) into a single
**versioned numerical feature vector** that the ML scoring engine
(Stage 6) consumes. Every feature is normalized to the closed interval
``[0, 1]`` so no single feature dominates because of scale differences, and
the output is safe to feed directly into a classifier.

Design notes:
  * The vector shape is fixed at ``(N_FEATURES,)`` — 12 permission + 5 certificate
    + 8 manifest + 8 string/code + 7 app-twin + 12 dynamic features
    + 7 availability masks.
    ``FEATURE_NAMES`` documents the slot occupied by each feature so results
    stay self-describing and future SHAP explanations can label them.
  * When a stage produced no data (e.g. dynamic sandbox not deployed, or a
    stage returned a non-``COMPLETED`` status), the affected features are
    filled with zeros and explicit Twin/dynamic availability masks. Missing
    static fields still require analyst review; they are not proof of safety.
  * All raw values are clamped to ``[0, 1]`` as a final guard; the
    ``validate_feature_vector`` helper asserts shape, finiteness and range so
    callers can fail fast on corrupted inputs.
"""

import numpy as np

from .schema import FEATURE_NAMES, N_FEATURES, NORMALIZERS, validate_feature_vector

# Permission suffixes (Stage 2) that map to the first 12 feature slots.
_PERMISSION_SUFFIXES = [
    "READ_SMS", "RECEIVE_SMS", "SEND_SMS",
    "BIND_ACCESSIBILITY_SERVICE", "BIND_DEVICE_ADMIN", "SYSTEM_ALERT_WINDOW",
    "RECORD_AUDIO", "READ_CONTACTS", "READ_CALL_LOG",
    "CAMERA", "GET_ACCOUNTS", "RECEIVE_BOOT_COMPLETED",
]

# Normalization ceilings for continuous dynamic features (guide §7.2).
_DYNAMIC_NORMALIZERS = {
    "network_calls_count": NORMALIZERS["dyn_network_calls"],
    "c2_connections_count": NORMALIZERS["dyn_c2_count"],
    "foreign_ip_connections": NORMALIZERS["dyn_foreign_ips"],
    "data_sent_total_kb": NORMALIZERS["dyn_data_sent_kb"],
    "otp_theft_api_calls": NORMALIZERS["dyn_otp_apis"],
}


def _clamp(value: float) -> float:
    """Clamp any raw value to the closed interval [0, 1]."""
    if not np.isfinite(float(value)):
        raise ValueError("Non-finite raw feature")
    return min(1.0, max(0.0, float(value)))


def _min_norm(count: int, cap: int) -> float:
    """Normalize a bounded count: min(count, cap) / cap."""
    return _clamp(min(int(count or 0), cap) / cap)


def _has_perm(perms: dict, suffix: str) -> int:
    """1 if any permission whose name ends with ``suffix`` is requested.

    Permission lists are tier-grouped (CRITICAL/HIGH/MEDIUM/LOW) by the
    Stage 2 permission analyzer; a substring match on the terminal name keeps
    this robust to the ``android.permission.*`` prefix.
    """
    all_perms = (
        (perms.get("CRITICAL") or []) + (perms.get("HIGH") or [])
        + (perms.get("MEDIUM") or []) + (perms.get("LOW") or [])
    )
    return int(any(p.rsplit(".", 1)[-1] == suffix for p in all_perms))


def _has_intent(intent_filters: list, fragment: str) -> int:
    return int(any(fragment in f for f in (intent_filters or [])))


def _cert_not_psb(cert: dict, twin: dict) -> int:
    """Legacy name for an observed mismatch, never registry non-membership."""
    l1 = (twin.get("levels") or {}).get("L1") or {}
    return int(l1.get("status") == "MISMATCH" and l1.get("match") is False)


def _comparison_available(level: dict, certificate=False) -> bool:
    if certificate:
        return level.get("status") in ("MATCH", "MISMATCH") and isinstance(level.get("match"), bool)
    return level.get("status") == "COMPLETED"


def _dyn(dynamic: dict | None, key: str) -> float:
    """Safely extract a dynamic feature, returning 0.0 if unavailable."""
    if not dynamic:
        return 0.0

    val = dynamic.get(key, 0)

    if key in _DYNAMIC_NORMALIZERS:
        return _clamp(float(val) / _DYNAMIC_NORMALIZERS[key])

    return float(bool(val))


def _compute_features(static: dict, twin: dict, dynamic: dict | None) -> list[float]:
    perms = static.get("permissions") or {}
    cert = static.get("certificate") or {}
    manifest = static.get("manifest") or {}
    strings = (static.get("strings") or {}).get("findings") or {}

    exported = manifest.get("exported_components") or []
    exported_receivers = [e for e in exported if e.get("type") == "receiver"]
    exported_services = [e for e in exported if e.get("type") == "service"]
    intent_filters = manifest.get("intent_filters") or []
    app_flags = manifest.get("application_flags") or {}
    twin_levels = twin.get("levels") or {}
    if twin.get("status") in ("DISABLED", "FAILED", "ERROR", "NO_MATCH", "NO_REFERENCE"):
        twin_levels = {}
        twin = {}

    min_sdk = int(manifest.get("min_sdk") or 21)
    target_sdk = int(manifest.get("target_sdk") or 33)

    l1 = twin_levels.get("L1") or {}
    l2 = twin_levels.get("L2") or {}
    l3 = twin_levels.get("L3") or {}
    l4 = twin_levels.get("L4") or {}
    l5 = twin_levels.get("L5") or {}
    masks = [_comparison_available(l1, True)] + [
        _comparison_available(level) for level in (l2, l3, l4, l5)
    ]
    dynamic_available = bool(dynamic) and dynamic.get("status", "COMPLETED") == "COMPLETED"
    if not dynamic_available:
        dynamic = None

    features = [
        # ── PERMISSION FEATURES (12) ─────────────────────────────────────
        *[float(_has_perm(perms, suffix)) for suffix in _PERMISSION_SUFFIXES],

        # ── CERTIFICATE FEATURES (5) ─────────────────────────────────────
        # Default False: absence of cert metadata ≠ self-signed.
        float(int(cert.get("is_self_signed", False))),
        _clamp(int(cert.get("validity_days") or 0) / NORMALIZERS["cert_validity_days"]),
        float(int(cert.get("is_debug_cert", False))),
        float(_cert_not_psb(cert, twin)),
        _clamp(int(cert.get("days_since_issued") or 0) / NORMALIZERS["cert_days_since_issued"]),

        # ── MANIFEST FEATURES (8) ────────────────────────────────────────
        _min_norm(len(exported), NORMALIZERS["manifest_exported_count"]),
        _min_norm(len(exported_receivers), NORMALIZERS["manifest_exported_receivers"]),
        _min_norm(len(exported_services), NORMALIZERS["manifest_exported_services"]),
        float(_has_intent(intent_filters, "SMS_RECEIVED")),
        float(_has_intent(intent_filters, "BOOT_COMPLETED")),
        float(int(app_flags.get("allow_backup", False))),
        _clamp((min_sdk - 1) / NORMALIZERS["manifest_min_sdk"]),
        _clamp((target_sdk - 1) / NORMALIZERS["manifest_target_sdk"]),

        # ── STRING / CODE FEATURES (8) ───────────────────────────────────
        _min_norm(len(strings.get("ip_address") or []), NORMALIZERS["str_ip_count"]),
        _min_norm(len(strings.get("url_http") or []), NORMALIZERS["str_url_count"]),
        float(int(len(strings.get("otp_regex") or []) > 0)),
        _min_norm(len(strings.get("banking_keywords") or []), NORMALIZERS["str_banking_keywords"]),
        _min_norm(len(strings.get("suspicious_commands") or []), NORMALIZERS["str_suspicious_cmds"]),
        float(int(len(strings.get("base64_payload") or []) > 0)),
        float(int((static.get("strings") or {}).get("has_suspicious_urls", False))),
        float(int((static.get("strings") or {}).get("has_ip_addresses", False))),

        # ── APP TWIN FEATURES (7) ────────────────────────────────────────
        float(any(masks)),
        _clamp(float(l4.get("ui_similarity_score") or 0) / NORMALIZERS["twin_ui_similarity"]) if masks[3] else 0.0,
        _clamp(float(l1.get("score_contribution") or 0) / NORMALIZERS["twin_cert_score"]) if masks[0] else 0.0,
        _min_norm(len(l2.get("critical_permissions_injected") or []), NORMALIZERS["twin_perm_delta"]) if masks[1] else 0.0,
        _min_norm(l3.get("injected_classes_total", len(l3.get("injected_classes") or [])), NORMALIZERS["twin_injected_classes"]) if masks[2] else 0.0,
        _min_norm(sum(bool(e.get("suspicious")) for e in l5.get("injected_endpoints", [])), NORMALIZERS["twin_c2_servers"]) if masks[4] else 0.0,
        float(l4.get("classification") == "CONFIRMED_VISUAL_CLONE") if masks[3] else 0.0,

        # ── DYNAMIC FEATURES (12) — zeros if dynamic disabled ────────────
        _dyn(dynamic, "network_calls_count"),
        _dyn(dynamic, "c2_connections_count"),
        _dyn(dynamic, "data_exfiltrated"),
        _dyn(dynamic, "overlay_detected"),
        _dyn(dynamic, "otp_theft_api_calls"),
        _dyn(dynamic, "imsi_theft_detected"),
        _dyn(dynamic, "clipboard_sniff"),
        _dyn(dynamic, "shell_execution"),
        _dyn(dynamic, "dynamic_code_loading"),
        _dyn(dynamic, "audio_recording"),
        _dyn(dynamic, "foreign_ip_connections"),
        _dyn(dynamic, "data_sent_total_kb"),
    ]

    features.extend([float(any(masks)), *map(float, masks), float(dynamic_available)])
    return features


class FeatureExtractor:
    """Builds the unified BankShield feature vector from stage outputs.

    Output: numpy array of shape ``(N_FEATURES,)`` — one row per APK.
    """

    def extract(self, static: dict | None = None,
                twin: dict | None = None,
                dynamic: dict | None = None) -> np.ndarray:
        """Compute the normalized (N_FEATURES,) feature vector as float32 numpy array."""
        features = _compute_features(static or {}, twin or {}, dynamic)
        return np.asarray(features, dtype=np.float32)

    def extract_dict(self, static: dict | None = None,
                     twin: dict | None = None,
                     dynamic: dict | None = None) -> dict[str, float]:
        """Compute the feature vector as an ordered ``{name: value}`` mapping.

        Useful for reporting and debugging without losing feature labels.
        """
        features = _compute_features(static or {}, twin or {}, dynamic)
        return {
            name: round(float(value), 6)
            for name, value in zip(FEATURE_NAMES, features)
        }
