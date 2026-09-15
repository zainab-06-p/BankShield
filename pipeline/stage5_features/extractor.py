"""Stage 5 — Feature Extraction & Normalization.

Combines the outputs of Stages 2 (static analysis), 3 (app twin detection)
and 4 (supporting intelligence: dynamic behavior / VirusTotal) into a single
**52-dimensional numerical feature vector** that the ML scoring engine
(Stage 6) consumes. Every feature is normalized to the closed interval
``[0, 1]`` so no single feature dominates because of scale differences, and
the output is safe to feed directly into a classifier.

Design notes:
  * The vector shape is fixed at ``(52,)`` — 12 permission + 5 certificate
    + 8 manifest + 8 string/code + 7 app-twin + 12 dynamic features.
    ``FEATURE_NAMES`` documents the slot occupied by each feature so results
    stay self-describing and future SHAP explanations can label them.
  * When a stage produced no data (e.g. dynamic sandbox not deployed, or a
    stage returned a non-``COMPLETED`` status), the affected features are
    filled with safe neutral values (zeros, or the guide's conservative
    defaults) rather than failing the whole job.
  * All raw values are clamped to ``[0, 1]`` as a final guard; the
    ``validate_feature_vector`` helper asserts shape, finiteness and range so
    callers can fail fast on corrupted inputs.
"""

import numpy as np

FEATURE_NAMES: list[str] = [
    # ── PERMISSION FEATURES (12) ────────────────────────────────────────
    "perm_read_sms", "perm_receive_sms", "perm_send_sms",
    "perm_accessibility", "perm_device_admin", "perm_system_alert",
    "perm_record_audio", "perm_read_contacts", "perm_read_call_log",
    "perm_camera", "perm_get_accounts", "perm_boot_completed",
    # ── CERTIFICATE FEATURES (5) ────────────────────────────────────────
    "cert_self_signed", "cert_validity_days", "cert_is_debug",
    "cert_not_psb", "cert_days_since_issued",
    # ── MANIFEST FEATURES (8) ───────────────────────────────────────────
    "manifest_exported_count", "manifest_exported_receivers",
    "manifest_exported_services", "manifest_sms_filter",
    "manifest_boot_filter", "manifest_allow_backup",
    "manifest_min_sdk", "manifest_target_sdk",
    # ── STRING / CODE FEATURES (8) ──────────────────────────────────────
    "str_ip_count", "str_url_count", "str_otp_regex",
    "str_banking_keywords", "str_suspicious_cmds",
    "str_base64_payload", "str_suspicious_urls", "str_has_ips",
    # ── APP TWIN FEATURES (7) ───────────────────────────────────────────
    "twin_matched", "twin_ui_similarity", "twin_cert_score",
    "twin_perm_delta", "twin_injected_classes", "twin_c2_servers",
    "twin_visual_clone",
    # ── DYNAMIC FEATURES (12) — zeros when dynamic analysis is disabled ─
    "dyn_network_calls", "dyn_c2_count", "dyn_data_exfiltrated",
    "dyn_overlay", "dyn_otp_apis", "dyn_imsi_theft",
    "dyn_clipboard", "dyn_shell_exec", "dyn_dex_load",
    "dyn_audio_recording", "dyn_foreign_ips", "dyn_data_sent_kb",
]

N_FEATURES = len(FEATURE_NAMES)

# Permission suffixes (Stage 2) that map to the first 12 feature slots.
_PERMISSION_SUFFIXES = [
    "READ_SMS", "RECEIVE_SMS", "SEND_SMS",
    "BIND_ACCESSIBILITY_SERVICE", "BIND_DEVICE_ADMIN", "SYSTEM_ALERT_WINDOW",
    "RECORD_AUDIO", "READ_CONTACTS", "READ_CALL_LOG",
    "CAMERA", "GET_ACCOUNTS", "RECEIVE_BOOT_COMPLETED",
]

# Normalization ceilings for continuous dynamic features (guide §7.2).
_DYNAMIC_NORMALIZERS = {
    "network_calls_count": 50,
    "c2_connections_count": 10,
    "foreign_ip_connections": 10,
    "data_sent_total_kb": 1000,
    "otp_theft_api_calls": 5,
}


def _clamp(value: float) -> float:
    """Clamp any raw value to the closed interval [0, 1]."""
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
    return int(any(suffix in p for p in all_perms))


def _has_intent(intent_filters: list, fragment: str) -> int:
    return int(any(fragment in f for f in (intent_filters or [])))


def _cert_not_psb(cert: dict, twin: dict) -> int:
    """1 when the signing cert is not a known PSB cert AND the app appears to
    be impersonating a PSB app (i.e. the twin engine matched it).

    Critical design: a random non-bank APK (F-Droid, a generic utility, etc.)
    legitimately has a non-PSB cert — that is NOT a risk signal. This feature
    should only fire when the app is *actually pretending to be a bank app*:

    * ``is_psb_cert=True``          → app IS signed with the real bank key → 0
    * ``genuine_app_confirmed=True`` → twin scorer confirmed genuine cert → 0
    * L1 ``cert_verified_genuine=True`` → fingerprint matched exactly → 0
    * L1 status ``NO_REFERENCE``    → no reference fingerprint available;
                                       cannot conclude cert is wrong → 0
    * L1 ``match=True``             → cert fingerprint matches registry → 0
    * twin status not MATCHED        → app not impersonating a PSB → 0
    * twin MATCHED + L1 mismatch/None on a non-NO_REFERENCE entry → 1
    """
    if cert.get("is_psb_cert"):
        return 0

    twin_status = twin.get("status", "")
    if twin_status not in ("MATCHED", "MATCH_FOUND"):
        # App was NOT flagged as a twin — cert_not_psb is not meaningful here.
        return 0

    # Twin scorer explicitly confirmed the app is the genuine bank app.
    if twin.get("genuine_app_confirmed"):
        return 0

    l1 = (twin.get("levels") or {}).get("L1") or {}

    # Cert fingerprint is verified to match the official PSB cert.
    if l1.get("cert_verified_genuine") or l1.get("match") is True:
        return 0

    # No reference fingerprint in the registry — we cannot conclude mismatch.
    # Returning 1 here caused false positives for every real bank app in the
    # starter registry (where cert_sha256_fingerprint is blank). Fixed: treat
    # NO_REFERENCE as "unknown", not "mismatched".
    if l1.get("status") == "NO_REFERENCE":
        return 0

    # Re-signed cert on a PSB-matched app where we DO have a reference → 1.
    return 1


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

    min_sdk = int(manifest.get("min_sdk") or 21)
    target_sdk = int(manifest.get("target_sdk") or 33)

    l1 = twin_levels.get("L1") or {}
    l2 = twin_levels.get("L2") or {}
    l4 = twin_levels.get("L4") or {}

    features = [
        # ── PERMISSION FEATURES (12) ─────────────────────────────────────
        *[float(_has_perm(perms, suffix)) for suffix in _PERMISSION_SUFFIXES],

        # ── CERTIFICATE FEATURES (5) ─────────────────────────────────────
        # Default False: absence of cert metadata ≠ self-signed.
        float(int(cert.get("is_self_signed", False))),
        _clamp(int(cert.get("validity_days") or 0) / 36500),
        float(int(cert.get("is_debug_cert", False))),
        float(_cert_not_psb(cert, twin)),
        _clamp(int(cert.get("days_since_issued") or 0) / 3650),

        # ── MANIFEST FEATURES (8) ────────────────────────────────────────
        _min_norm(len(exported), 10),
        _min_norm(len(exported_receivers), 5),
        _min_norm(len(exported_services), 5),
        float(_has_intent(intent_filters, "SMS_RECEIVED")),
        float(_has_intent(intent_filters, "BOOT_COMPLETED")),
        float(int(app_flags.get("allow_backup", False))),
        _clamp((min_sdk - 1) / 35),
        _clamp((target_sdk - 1) / 35),

        # ── STRING / CODE FEATURES (8) ───────────────────────────────────
        _min_norm(len(strings.get("ip_address") or []), 10),
        _min_norm(len(strings.get("url_http") or []), 20),
        float(int(len(strings.get("otp_regex") or []) > 0)),
        _min_norm(len(strings.get("banking_keywords") or []), 20),
        _min_norm(len(strings.get("suspicious_commands") or []), 5),
        float(int(len(strings.get("base64_payload") or []) > 0)),
        float(int((static.get("strings") or {}).get("has_suspicious_urls", False))),
        float(int((static.get("strings") or {}).get("has_ip_addresses", False))),

        # ── APP TWIN FEATURES (7) ────────────────────────────────────────
        # twin_matched=1 only when the twin engine confirms a meaningful match
        # that is NOT the genuine bank app:
        #   - status must be MATCHED / MATCH_FOUND
        #   - tamper_risk_score > 0 (guards against empty-registry NO_REFERENCE)
        #   - genuine_app_confirmed must be False (real app → NOT a threat)
        float(int(
            twin.get("status") in ("MATCHED", "MATCH_FOUND")
            and (twin.get("tamper_risk_score") or 0) > 0
            and not twin.get("genuine_app_confirmed", False)
        )),
        _clamp(float(twin.get("twin_similarity_score") or 0) / 100),
        _clamp(float(l1.get("score_contribution") or 0) / 35),
        _min_norm(len(l2.get("critical_permissions_injected") or []), 5),
        _min_norm(len(twin.get("injected_classes") or []), 10),
        _min_norm(len(twin.get("c2_servers") or []), 5),
        float(int(l4.get("classification") == "CONFIRMED_VISUAL_CLONE")),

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

    return features


class FeatureExtractor:
    """Builds the unified BankShield feature vector from stage outputs.

    Output: numpy array of shape ``(52,)`` — one row per APK.
    """

    def extract(self, static: dict | None = None,
                twin: dict | None = None,
                dynamic: dict | None = None) -> np.ndarray:
        """Compute the normalized (52,) feature vector as float32 numpy array."""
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


def validate_feature_vector(vec: np.ndarray) -> bool:
    """Ensure all features are finite, in ``[0, 1]``, and the shape is (52,).

    Raises AssertionError describing the violation; returns True otherwise.
    """
    vec = np.asarray(vec)
    assert vec.shape == (N_FEATURES,), (
        f"Expected {N_FEATURES} features, got {vec.shape}"
    )
    assert not np.any(np.isnan(vec)), "NaN detected in feature vector"
    assert not np.any(np.isinf(vec)), "Inf detected in feature vector"
    assert np.all((vec >= 0) & (vec <= 1.0 + 1e-9)), (
        f"Feature out of range: {vec[(vec < 0) | (vec > 1.0 + 1e-9)]}"
    )
    return True
