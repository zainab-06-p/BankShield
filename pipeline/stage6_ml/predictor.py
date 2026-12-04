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


def model_feature_names(metadata: dict) -> list[str]:
    """Resolve the schema columns a model consumes, in order.

    A model may declare either the full Stage 5 schema or an **ordered subset**
    of it. Feature order is append-only (new schema versions add columns at the
    end), so a model trained before a schema extension can still score a
    current vector by selecting the columns it was trained on — provided the
    declared names exist in the current schema and keep their relative order.
    """
    names = metadata.get("feature_names")
    if not names:
        # No declared subset means the full schema; load_ensemble still checks
        # the artifact widths against it.
        return list(FEATURE_NAMES)
    names = list(names)
    if names == list(FEATURE_NAMES):
        return names
    positions = []
    for name in names:
        if name not in FEATURE_NAMES:
            raise ModelUnavailableError(
                f"model feature '{name}' is not part of the current Stage 5 schema"
            )
        positions.append(FEATURE_NAMES.index(name))
    if len(set(positions)) != len(positions) or positions != sorted(positions):
        raise ModelUnavailableError(
            "model feature_names must be an ordered subset of the current Stage 5 schema"
        )
    return names


def load_ensemble(models_dir: Path | str = MODEL_DIR):
    """Load and return ``(rf, xgb, meta, metadata)``.

    Raises :class:`ModelUnavailableError` if any artifact is missing or the
    feature contract is violated. Callers feed the vector through
    :func:`model_feature_names` before scoring.
    """
    import joblib

    models_dir = Path(models_dir)
    metadata = _load_metadata(models_dir)
    names = model_feature_names(metadata)

    if names == list(FEATURE_NAMES):
        if metadata.get("schema_hash") != SCHEMA_HASH or metadata.get("schema_version") != SCHEMA_VERSION:
            raise ModelUnavailableError("Model schema semantics do not match the extractor; retraining required")
    else:
        # A subset model is still tied to the extractor it was trained against:
        # the declared columns must come from the *current* schema definition.
        declared = metadata.get("subset_of_schema") or {}
        if declared.get("schema_hash") != SCHEMA_HASH:
            raise ModelUnavailableError(
                "Model was trained against an older feature schema; retraining required"
            )

    if metadata.get("classes") != CLASSES or metadata.get("n_features") != len(names):
        raise ModelUnavailableError("Model class order or feature count mismatch")
    if metadata.get("dataset_kind") not in ("analyst_golden_set", "synthetic_benchmark"):
        raise ModelUnavailableError("Synthetic fixture or unknown-dataset models are not deployment eligible")
    if metadata.get("deployment_eligible") is not True:
        raise ModelUnavailableError("Model is not marked deployment eligible")
    if not metadata.get("decision_policy") or metadata.get("calibration", {}).get("method") not in ("sigmoid", "none"):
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
    for model, width in ((rf, len(names)), (xgb, len(names)), (meta, 8)):
        if getattr(model, "n_features_in_", None) != width or list(getattr(model, "classes_", [])) != list(range(4)):
            raise ModelUnavailableError("Artifact feature width or class ordering mismatch")
    return rf, xgb, meta, metadata


def _to_matrix(feature_vector, names=None) -> np.ndarray:
    """Validate a Stage 5 vector and select the model's columns.

    Returns ``(1, len(names))`` float32; ``names=None`` means the full schema.
    """
    arr = np.asarray(feature_vector, dtype=np.float32)
    if arr.shape != (len(FEATURE_NAMES),):
        raise ValueError(
            f"feature_vector must have shape ({len(FEATURE_NAMES)},), "
            f"got {arr.shape}"
        )
    validate_feature_vector(arr)
    if names is None or list(names) == list(FEATURE_NAMES):
        return arr.reshape(1, -1)
    columns = [FEATURE_NAMES.index(name) for name in names]
    return arr[columns].reshape(1, -1)


def predict_ensemble(feature_vector, models_dir: Path | str = MODEL_DIR) -> dict:
    """Score a feature vector with the trained stacked ensemble.

    Returns a dict with ``risk_class``, ``confidence``, ``probabilities``
    (per risk class), ``model_version`` and ``method``.
    """
    rf, xgb, meta, metadata = load_ensemble(models_dir)
    X = _to_matrix(feature_vector, model_feature_names(metadata))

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
    # OTP / device-control permissions.
    # SMS permissions alone are NOT a trojan signal: Indian banking apps
    # legitimately request them for OTP auto-read. They carry a small ambient
    # weight and only reach their full strength through the corroboration
    # bonuses below (SMS filter, OTP regex, accessibility or overlay).
    "perm_read_sms": 3.0,
    "perm_receive_sms": 2.0,
    "perm_send_sms": 2.5,
    "perm_accessibility": 6.0,
    "perm_device_admin": 5.0,
    "perm_system_alert": 4.0,
    # privacy-invasive permissions
    "perm_record_audio": 3.0,
    "perm_read_contacts": 1.5,
    "perm_get_accounts": 1.5,
    "perm_read_call_log": 1.5,
    # camera is standard for banking KYC/cheque scanning — low base weight.
    "perm_camera": 0.3,
    # certificate
    # cert_self_signed: legitimate sideloaded apps frequently use self-signed
    # certs — weight lowered to reduce false positives.
    "cert_self_signed": 1.0,
    # cert_not_psb: small ambient weight for standalone detection;
    # the heavy weight is applied as a twin-gated interaction term below.
    # Feature now only fires on confirmed re-signed clones (see extractor.py).
    "cert_not_psb": 1.0,
    "cert_is_debug": 2.0,
    # manifest
    "manifest_sms_filter": 5.0,
    "manifest_boot_filter": 1.5,
    "manifest_allow_backup": 1.0,
    # strings
    "str_otp_regex": 5.0,
    "str_base64_payload": 4.0,
    "str_suspicious_urls": 4.0,
    "str_suspicious_cmds": 2.0,
    "str_ip_count": 1.0,
    "str_url_count": 0.3,   # many legitimate apps have lots of URLs — lowered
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

# Thresholds kept unchanged. The previous hard cap at 24 meant that a clone
# with strong corroborating evidence could never reach HIGH; the cap now only
# applies to permission-only apps with no corroboration (see rule_based_predict).
_RULE_THRESHOLDS = [("LOW", 0.0), ("MEDIUM", 15.0), ("HIGH", 25.0), ("CRITICAL", 40.0)]

# Bumped whenever the rule weights/thresholds or the evidence policy below
# change meaning. Persisted results carry this value so a scan produced by an
# older contract is re-analysed instead of served with a stale verdict.
SCORING_VERSION = "2.2"

_CLASS_ORDER = {name: rank for rank, name in enumerate(CLASSES)}
_MIN_SCORE_FOR_CLASS = {"MEDIUM": 15.0, "HIGH": 25.0, "CRITICAL": 40.0}


def _feature_map(feature_vector) -> dict[str, float]:
    arr = np.asarray(feature_vector, dtype=np.float64).reshape(-1)
    if arr.shape != (len(FEATURE_NAMES),):
        raise ValueError(
            f"feature_vector must have shape ({len(FEATURE_NAMES)},), "
            f"got {arr.shape}"
        )
    return {name: float(arr[i]) for i, name in enumerate(FEATURE_NAMES)}


def _confidence_from_score(score: float) -> float:
    """Margin-based confidence: distance to the nearest class boundary."""
    boundaries = [t for _, t in _RULE_THRESHOLDS[1:]]
    margin = min(abs(score - b) for b in boundaries) / 8.0
    return round(min(0.98, max(0.5, 0.5 + margin * 0.48)), 4)


def _independent_malware_evidence(features: dict) -> bool:
    """Runtime/clone evidence that a bank signature cannot explain away.

    A genuine signature proves *who* shipped the APK — not that every byte in
    it is benign. Injected code, observed C2 traffic and sandbox exfiltration
    therefore stay in force even for a cert-verified genuine app.
    """
    return bool(
        features.get("twin_injected_classes")
        or features.get("twin_c2_servers")
        or features.get("dyn_data_exfiltrated")
        or features.get("dyn_c2_count")
        or features.get("dyn_overlay")
        or features.get("dyn_otp_apis")
        or features.get("dyn_imsi_theft")
        or features.get("dyn_shell_exec")
        or features.get("dyn_dex_load")
        or features.get("dyn_clipboard")
    )


def _credential_stealer_pattern(features: dict) -> bool:
    """SMS interception *plus* overlay/accessibility control, corroborated.

    This is the classic banking-trojan triad. Any one of these permissions is
    routine in a real bank app; all three together still need one measured
    code/certificate signal (OTP pattern, payload, suspicious URL/command, SMS
    filter or a self-signed key) before they earn a HIGH verdict — permissions
    alone must never be enough.
    """
    sms = bool(
        features.get("perm_read_sms")
        or features.get("perm_receive_sms")
        or features.get("perm_send_sms")
    )
    triad = sms and bool(features.get("perm_accessibility")) and bool(
        features.get("perm_system_alert")
    )
    corroborating = any(
        features.get(name)
        for name in (
            "str_otp_regex", "str_base64_payload", "str_suspicious_urls",
            "str_suspicious_cmds", "manifest_sms_filter", "cert_self_signed",
        )
    )
    return triad and corroborating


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

    sms_perms = (
        features["perm_read_sms"] or features["perm_receive_sms"]
        or features["perm_send_sms"]
    )

    # When the twin engine compared the signing certificate against a measured
    # reference and it MATCHED (twin_cert_available=1, cert_not_psb=0), this is
    # a registered genuine PSB app.  Static string heuristics (otp_regex,
    # base64, suspicious_urls, suspicious_cmds) fire on *any* large banking app
    # that handles OTPs, uses third-party SDKs and links to bank URLs — they are
    # NOT clone signals in that context.
    #
    # twin_matched alone is not enough: it is also 1 when only a manifest/UI
    # comparison ran against a reference whose certificate is unknown, so the
    # certificate mask is required before treating the app as verified.
    confirmed_genuine = bool(
        features["twin_cert_available"]
        and features["twin_matched"]
        and not features["cert_not_psb"]
    )

    if confirmed_genuine:
        # SMS on a cert-verified banking app is expected; don't treat it as harvest.
        sms_harvest = False
    else:
        # Corroboration, not permission presence, is what makes an SMS request a
        # trojan signal. A real bank app may read OTPs with no filter/regex and no
        # accessibility or overlay access; a credential stealer normally has one.
        sms_harvest = sms_perms and (
            features["manifest_sms_filter"] or features["str_otp_regex"]
            or features["perm_accessibility"] or features["perm_system_alert"]
        )

    overlay_abuse = features["perm_accessibility"] and features["perm_system_alert"]
    debug_signed = features["cert_self_signed"] and features["cert_is_debug"]
    score += 6.0 * sms_harvest + 4.0 * overlay_abuse + 2.0 * debug_signed

    dynamic_threat = features["dyn_data_exfiltrated"] and (
        features["dyn_c2_count"] > 0 or features["dyn_imsi_theft"] > 0
    )
    clone_threat = features["cert_not_psb"] and (
        features["twin_perm_delta"] > 0 or features["twin_injected_classes"] > 0
    )
    # A package that matches a measured bank reference but carries a different
    # signing certificate is a re-signed clone even when permissions and class
    # inventory are byte-identical. Price that at the HIGH threshold so the
    # decisive evidence is not diluted by otherwise-clean static features.
    resigned_reference_clone = features["cert_not_psb"] and features["twin_matched"]
    corroborated = bool(
        features["manifest_sms_filter"] or features["str_otp_regex"]
        or features["str_base64_payload"] or features["str_suspicious_urls"]
        or features["str_suspicious_cmds"] or debug_signed
        or features["cert_not_psb"] or features["twin_c2_servers"]
        or features["twin_visual_clone"] or features["twin_injected_classes"]
        or features["dyn_c2_count"] or features["dyn_data_exfiltrated"]
        or features["dyn_overlay"] or features["dyn_otp_apis"]
    )
    independent_evidence = _independent_malware_evidence(features)

    if confirmed_genuine and not independent_evidence:
        # Verified genuine app: none of the static noise above is evidence of
        # tampering, so the verdict is LOW. Injected code / C2 / sandbox
        # exfiltration still fall through to the evidence-driven floors below.
        score = min(score, 8.0)
    elif dynamic_threat:
        score = max(score, 40.0)
    elif clone_threat:
        score = max(score, 30.0)
    elif resigned_reference_clone:
        score = max(score, 25.0)
    elif _credential_stealer_pattern(features):
        # Bank-trojan triad without a registry match (a fake that does not
        # impersonate a *known* package) still earns a HIGH verdict.
        score = max(score, 30.0)
    elif not corroborated:
        # Permission-only apps (banking apps, privacy-heavy utilities) must not
        # reach HIGH on permissions alone. This replaces the old unconditional
        # cap that also truncated corroborated clone evidence.
        score = min(score, 24.0)

    risk_class = "LOW"
    for cls, threshold in _RULE_THRESHOLDS:
        if score >= threshold:
            risk_class = cls

    confidence = _confidence_from_score(score)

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
        "scoring_version": SCORING_VERSION,
    }


# ─────────────────────────────────────────────────────────────────────────────
# Evidence policy — applied to *both* scoring paths
# ─────────────────────────────────────────────────────────────────────────────

def apply_evidence_policy(result: dict, feature_vector, vt: dict | None = None) -> dict:
    """Reconcile a scored verdict with the measured twin/VirusTotal evidence.

    The model/rule weights answer "how malicious does this look in isolation".
    This policy answers the identity question, which the feature weights cannot
    express on their own:

    * A measured certificate MATCH proves the APK is the genuine bank build, so
      its own legitimate OTP/SDK/URL code drops it to LOW — unless independent
      malware evidence (injected code, C2, sandbox exfiltration) or a positive
      VirusTotal verdict contradicts that.
    * A measured certificate MISMATCH on a package that exactly matches *or
      impersonates* a measured bank reference is a re-signed clone: at least
      HIGH, CRITICAL when injected code or C2 was also measured.
    * VirusTotal detections escalate independently. Zero detections never
      downgrade a verdict: an unseen APK is not thereby proven clean.
    """
    features = _feature_map(feature_vector)
    current = result["risk_class"]
    target = _CLASS_ORDER[current]
    events: list[dict] = []

    def escalate(rank: int, rule: str, reason: str) -> None:
        nonlocal target
        if rank > target:
            events.append({
                "rule": rule,
                "from": CLASSES[target],
                "to": CLASSES[rank],
                "reason": reason,
            })
            target = rank

    vt = vt or {}
    vt_lookup_ok = vt.get("status") in ("COMPLETED", "CACHE_HIT")
    malicious = int(vt.get("malicious_count") or 0) if vt_lookup_ok else 0
    engines = int(vt.get("total_engines") or 0) if vt_lookup_ok else 0
    vt_escalated = False
    if malicious:
        if malicious >= 10 or (engines and malicious / engines >= 0.30):
            escalate(3, "virustotal_confirmed_malicious",
                     f"VirusTotal reports {malicious}/{engines} engines flagging this file")
            vt_escalated = True
        elif malicious >= 3:
            escalate(2, "virustotal_detections",
                     f"VirusTotal reports {malicious}/{engines} engines flagging this file")
            vt_escalated = True

    twin_matched = bool(features["twin_matched"])
    cert_compared = bool(features["twin_cert_available"])
    cert_mismatch = bool(features["cert_not_psb"] and twin_matched)
    confirmed_genuine = cert_compared and twin_matched and not cert_mismatch
    independent_evidence = _independent_malware_evidence(features)

    if confirmed_genuine and not independent_evidence and not vt_escalated:
        # Force LOW regardless of which path produced the original verdict.
        if target != 0:
            events.append({
                "rule": "genuine_certificate_confirmed",
                "from": CLASSES[target],
                "to": "LOW",
                "reason": "Signing certificate matches the measured bank reference",
            })
        target = 0
    elif cert_mismatch:
        rank = 3 if (features["twin_injected_classes"] or features["twin_c2_servers"]) else 2
        escalate(rank, "resigned_reference_clone",
                 "Package matches (or impersonates) a measured bank reference but the "
                 "signing certificate differs")

    policy = {"scoring_version": SCORING_VERSION, "policy_adjustments": events}
    if target == _CLASS_ORDER[result["risk_class"]]:
        return {**result, **policy}

    new_class = CLASSES[target]
    adjusted = {**result, **policy, "risk_class": new_class, "risk_class_source": "evidence_policy"}
    if adjusted.get("method") == "rule_based":
        score = float(adjusted.get("score") or 0.0)
        if new_class == "LOW":
            score = min(score, 8.0)
        else:
            score = max(score, _MIN_SCORE_FOR_CLASS[new_class])
        adjusted["score"] = round(score, 2)
        confidence = _confidence_from_score(score)
        adjusted["confidence"] = confidence
        adjusted["probabilities"] = {
            c: (round(confidence, 4) if c == new_class else round((1.0 - confidence) / 3.0, 4))
            for c in CLASSES
        }
    return adjusted


def cached_result_is_current(cached: dict | None) -> bool:
    """Whether a cached analysis is a complete result of the current contract.

    Rule-based results persisted before the corroboration-gated scorer have no
    ``ml.score``, and results produced before :data:`SCORING_VERSION` used a
    different evidence policy (e.g. a genuine bank app rated MEDIUM). Serving
    either from cache would keep showing the old verdict. A result whose
    Stage 9 report failed is incomplete (its PDF/IOC downloads 404), so it is
    re-analysed rather than served.
    Schema/feature freshness is checked separately by the caller.
    """
    if not cached:
        return False
    ml = cached.get("ml") or {}
    if ml.get("scoring_version") != SCORING_VERSION:
        return False
    if (cached.get("reports") or {}).get("status") != "COMPLETED":
        return False
    return not (ml.get("method") == "rule_based" and ml.get("score") is None)


def apply_rule_floor(result: dict, feature_vector) -> dict:
    """Keep the heuristic as a severity floor under the model's verdict.

    The ensemble supplies the probabilities, confidence and attribution, but a
    model trained on synthetic scenarios can under-call a threat the explicit
    corroboration rules catch (e.g. an unregistered impostor package with no
    reference to compare against). Taking the more severe of the two never
    lowers a model verdict; it only prevents the switch to ML from losing
    detection the rules already had. ``rule_floor`` records every override.
    """
    if result.get("method") != "stacked_ensemble":
        return result
    baseline = rule_based_predict(feature_vector)
    if _CLASS_ORDER[baseline["risk_class"]] <= _CLASS_ORDER[result["risk_class"]]:
        return result
    return {
        **result,
        "risk_class": baseline["risk_class"],
        "risk_class_source": "rule_floor",
        "rule_floor": {
            "from": result["risk_class"],
            "to": baseline["risk_class"],
            "rule_score": baseline.get("score"),
            "reason": "corroboration rules scored this sample more severely than the model",
        },
    }


def predict(feature_vector, models_dir: Path | str = MODEL_DIR, vt: dict | None = None,
            rule_floor: bool = True) -> dict:
    """Score a feature vector, preferring the trained ensemble.

    Falls back to the rule-based scorer when the ensemble artifacts are
    missing or cannot be loaded. ``method`` in the result tells the caller
    which path produced the score. The measurement-based evidence policy is
    applied afterwards, so both paths reach the same verdict for a genuine
    app, a re-signed clone, and a file with positive VirusTotal detections.
    """
    try:
        result = predict_ensemble(feature_vector, models_dir)
    except Exception as exc:  # noqa: BLE001
        result = rule_based_predict(feature_vector)
        result["fallback_reason"] = str(exc)
    result = apply_evidence_policy(result, feature_vector, vt)
    return apply_rule_floor(result, feature_vector) if rule_floor else result


__all__ = [
    "CLASSES",
    "MODEL_DIR",
    "ModelUnavailableError",
    "SCORING_VERSION",
    "apply_evidence_policy",
    "apply_rule_floor",
    "cached_result_is_current",
    "load_ensemble",
    "model_feature_names",
    "predict",
    "predict_ensemble",
    "rule_based_predict",
]
