"""Stage 6 — ML risk scoring at analysis time.

Loads the trained stacked ensemble (RandomForest + XGBoost + LogisticRegression
meta-learner) shipped by ``training/train_stage6_models.py`` and scores a
schema-versioned vector produced by ``pipeline.stage5_features``.

Two execution paths:

* ``predict()`` — tries the trained ensemble; falls back to a transparent
  rule-based scorer if the model artifacts are absent (fresh clone, models
  directory missing, or a corrupted model).
* ``predict_ensemble()`` / ``rule_based_predict()`` — the two paths
  explicitly.

ML dependencies (scikit-learn / xgboost / joblib) are imported lazily so this
module stays importable in a minimal environment and degrades gracefully to
the rule-based path.
"""

from __future__ import annotations

import json
from pathlib import Path

import numpy as np

from pipeline.stage5_features.schema import CLASSES, FEATURE_NAMES, SCHEMA_HASH, SCHEMA_VERSION, validate_feature_vector
from .decision import apply_policy, validate_probabilities

MODEL_DIR = Path(__file__).resolve().parent / "models"
CLASS_INDEX = {c: i for i, c in enumerate(CLASSES)}


class ModelUnavailableError(RuntimeError):
    """Raised when the trained ensemble cannot be loaded from disk."""


def _load_metadata(models_dir: Path) -> dict:
    meta_path = models_dir / "model_metadata.json"
    if not meta_path.exists():
        raise ModelUnavailableError(f"model_metadata.json not found in {models_dir}")
    with open(meta_path, "r", encoding="utf-8") as f:
        return json.load(f)


def load_ensemble(models_dir: Path | str = MODEL_DIR):
    """Load and return ``(rf, xgb, meta, metadata)``.

    Raises :class:`ModelUnavailableError` if any artifact is missing or the
    feature contract is violated.
    """
    import joblib

    models_dir = Path(models_dir)
    metadata = _load_metadata(models_dir)

    if metadata.get("feature_names") != FEATURE_NAMES:
        raise ModelUnavailableError(
            "model feature_names do not match Stage 5 FEATURE_NAMES; "
            "the model was trained against a different extractor"
        )

    if metadata.get("schema_hash") != SCHEMA_HASH or metadata.get("schema_version") != SCHEMA_VERSION:
        raise ModelUnavailableError("Model schema semantics do not match the extractor; retraining required")
    if metadata.get("classes") != CLASSES or metadata.get("n_features") != len(FEATURE_NAMES):
        raise ModelUnavailableError("Model class order or feature count mismatch")
    if metadata.get("dataset_kind") != "analyst_golden_set" or metadata.get("deployment_eligible") is not True:
        raise ModelUnavailableError("Synthetic or unreviewed candidate models are not deployment eligible")
    if not metadata.get("decision_policy") or metadata.get("calibration", {}).get("method") != "sigmoid":
        raise ModelUnavailableError("Missing validated decision policy or calibration contract")
    apply_policy(np.full((1, 4), .25), metadata["decision_policy"])

    version = metadata.get("model_version", "v1.6").lstrip("v")
    stem = f"v{version}"
    rf_path = models_dir / f"rf_{stem}.joblib"
    xgb_path = models_dir / f"xgb_{stem}.joblib"
    meta_path = models_dir / f"meta_learner_{stem}.joblib"

    missing = [p.name for p in (rf_path, xgb_path, meta_path) if not p.exists()]
    if missing:
        raise ModelUnavailableError(
            f"missing model artifacts in {models_dir}: {', '.join(missing)}"
        )

    rf = joblib.load(rf_path)
    xgb = joblib.load(xgb_path)
    meta = joblib.load(meta_path)
    for model, width in ((rf, len(FEATURE_NAMES)), (xgb, len(FEATURE_NAMES)), (meta, 8)):
        if getattr(model, "n_features_in_", None) != width or list(getattr(model, "classes_", [])) != list(range(4)):
            raise ModelUnavailableError("Artifact feature width or class ordering mismatch")
    return rf, xgb, meta, metadata


def _to_matrix(feature_vector) -> np.ndarray:
    """Validate a Stage 5 vector and reshape to (1, N_FEATURES) float32."""
    arr = np.asarray(feature_vector, dtype=np.float32)
    if arr.shape != (len(FEATURE_NAMES),):
        raise ValueError(
            f"feature_vector must have shape ({len(FEATURE_NAMES)},), "
            f"got {arr.shape}"
        )
    validate_feature_vector(arr)
    return arr.reshape(1, -1)


def predict_ensemble(feature_vector, models_dir: Path | str = MODEL_DIR) -> dict:
    """Score a feature vector with the trained stacked ensemble.

    Returns a dict with ``risk_class``, ``confidence``, ``probabilities``
    (per risk class), ``model_version`` and ``method``.
    """
    X = _to_matrix(feature_vector)
    rf, xgb, meta, metadata = load_ensemble(models_dir)

    base = np.hstack([rf.predict_proba(X), xgb.predict_proba(X)])
    probabilities = validate_probabilities(meta.predict_proba(base))
    probs = probabilities[0]
    idx = int(apply_policy(probabilities, metadata["decision_policy"])[0])
    return {
        "risk_class": CLASSES[idx],
        "confidence": round(float(probs[idx]), 6),
        "probabilities": {
            c: round(float(probs[i]), 6) for i, c in enumerate(CLASSES)
        },
        "model_version": metadata.get("model_version", "unknown"),
        "method": "stacked_ensemble",
        "confidence_kind": "sigmoid_calibrated_probability",
        "decision_policy": metadata["decision_policy"],
    }


# ─────────────────────────────────────────────────────────────────────────────
# Rule-based fallback — transparent heuristic mirroring the threat semantics
# ─────────────────────────────────────────────────────────────────────────────

_RULE_WEIGHTS = {
    # OTP / device-control permissions
    "perm_read_sms": 8.0,
    "perm_receive_sms": 6.0,
    "perm_send_sms": 5.0,
    "perm_accessibility": 5.0,
    "perm_device_admin": 5.0,
    "perm_system_alert": 4.0,
    # privacy-invasive permissions
    "perm_record_audio": 4.0,
    "perm_read_contacts": 3.0,
    "perm_get_accounts": 3.0,
    "perm_read_call_log": 2.0,
    # camera is standard for banking KYC/cheque scanning — low base weight.
    "perm_camera": 0.5,
    # certificate
    # cert_self_signed: legitimate sideloaded apps frequently use self-signed
    # certs — weight lowered from 1.5 → 1.0 to reduce false positives.
    "cert_self_signed": 1.0,
    # cert_not_psb: small ambient weight for standalone detection;
    # the heavy weight is applied as a twin-gated interaction term below.
    # Feature now only fires on confirmed re-signed clones (see extractor.py).
    "cert_not_psb": 1.0,
    "cert_is_debug": 2.0,
    # manifest
    "manifest_sms_filter": 4.0,
    "manifest_boot_filter": 2.0,
    "manifest_allow_backup": 1.0,
    # strings
    "str_otp_regex": 5.0,
    "str_base64_payload": 4.0,
    "str_suspicious_urls": 4.0,
    "str_suspicious_cmds": 2.0,
    "str_ip_count": 1.0,
    "str_url_count": 0.5,   # many legitimate apps have lots of URLs — lowered
    # twin-engine signals
    "twin_c2_servers": 5.0,
    "twin_perm_delta": 4.0,
    "twin_visual_clone": 4.0,
    "twin_cert_score": 3.0,
    "twin_injected_classes": 3.0,
    # dynamic signals (sandbox)
    "dyn_c2_count": 6.0,
    "dyn_data_exfiltrated": 5.0,
    "dyn_overlay": 4.0,
    "dyn_otp_apis": 2.0,
    "dyn_foreign_ips": 2.0,
    "dyn_network_calls": 1.0,
}

# Thresholds raised slightly (MEDIUM: 12 → 15) to reduce false positives for
# borderline legitimate apps that have a few permissions but no real threat
# signals. HIGH and CRITICAL are unchanged.
_RULE_THRESHOLDS = [("LOW", 0.0), ("MEDIUM", 15.0), ("HIGH", 25.0), ("CRITICAL", 40.0)]


def rule_based_predict(feature_vector) -> dict:
    """Uncalibrated heuristic fallback; missing references cannot establish safety."""
    arr = np.asarray(feature_vector, dtype=np.float64).reshape(-1)
    if arr.shape != (len(FEATURE_NAMES),):
        raise ValueError(
            f"feature_vector must have shape ({len(FEATURE_NAMES)},), "
            f"got {arr.shape}"
        )
    validate_feature_vector(arr)

    features = {name: float(arr[i]) for i, name in enumerate(FEATURE_NAMES)}

    score = 0.0
    for name, weight in _RULE_WEIGHTS.items():
        score += weight * features[name]
    # UI-clone similarity counts only against a non-genuine cert.
    score += 6.0 * features["twin_ui_similarity"] * features["cert_not_psb"]
    # cert_not_psb is a *cloning* signal — add heavy weight only when the twin
    # engine also confirmed a match (interaction term). This prevents generic
    # non-bank apps (cert_not_psb=1 always) from being over-penalized.
    score += 3.0 * features["cert_not_psb"] * features["twin_matched"]

    dynamic_threat = features["dyn_data_exfiltrated"] and (
        features["dyn_c2_count"] > 0 or features["dyn_imsi_theft"] > 0
    )
    clone_threat = features["cert_not_psb"] and (
        features["twin_perm_delta"] > 0 or features["twin_injected_classes"] > 0
    )
    static_interaction = (
        features["perm_read_sms"] and features["manifest_sms_filter"]
        and features["perm_accessibility"] and features["perm_system_alert"]
        and features["str_suspicious_urls"] and features["str_base64_payload"]
    )
    if dynamic_threat:
        score = max(score, 40.0)
    elif clone_threat:
        score = max(score, 25.0)
    elif not static_interaction:
        score = min(score, 24.0)

    risk_class = "LOW"
    for cls, threshold in _RULE_THRESHOLDS:
        if score >= threshold:
            risk_class = cls

    # Margin-based confidence: how far the score sits from the nearest
    # threshold, scaled to [0.5, 0.98].
    boundaries = [t for _, t in _RULE_THRESHOLDS[1:]]
    margin = min(abs(score - b) for b in boundaries) / 8.0
    confidence = round(min(0.98, max(0.5, 0.5 + margin * 0.48)), 4)

    return {
        "risk_class": risk_class,
        "confidence": confidence,
        "probabilities": {
            c: (round(confidence, 4) if c == risk_class else round((1.0 - confidence) / 3.0, 4))
            for c in CLASSES
        },
        "score": round(score, 2),
        "method": "rule_based",
        "confidence_kind": "uncalibrated_heuristic",
        "review_required": True,
    }


def predict(feature_vector, models_dir: Path | str = MODEL_DIR) -> dict:
    """Score a feature vector, preferring the trained ensemble.

    Falls back to the rule-based scorer when the ensemble artifacts are
    missing or cannot be loaded. ``method`` in the result tells the caller
    which path produced the score.
    """
    try:
        return predict_ensemble(feature_vector, models_dir)
    except Exception as exc:  # noqa: BLE001
        rule = rule_based_predict(feature_vector)
        rule["fallback_reason"] = str(exc)
        return rule


__all__ = [
    "CLASSES",
    "MODEL_DIR",
    "ModelUnavailableError",
    "load_ensemble",
    "predict",
    "predict_ensemble",
    "rule_based_predict",
]
