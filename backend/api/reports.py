from pathlib import Path

from fastapi import APIRouter, HTTPException, Query
from fastapi.responses import FileResponse, StreamingResponse
import json
from loguru import logger

from backend.config import settings
from backend.database import get_db
from backend.worker.pipeline import PENDING_STAGES
from pipeline.stage6_ml.predictor import cached_result_is_current

router = APIRouter()

# Conventional per-job artifact names, used when report metadata is missing
# (e.g. the DB was re-seeded but the files on disk survived).
_ARTIFACT_NAMES = {
    "pdf": "bankshield_report_{job_id}.pdf",
    "ioc_json": "iocs_{job_id}.json",
    "ioc_stix": "iocs_{job_id}.stix.json",
}


# Feature names that are permission- or infrastructure-driven and routinely
# inflate ML risk on otherwise legitimate apps -> classic false-positive inputs.
_FP_BENIGN_FEATURES = {
    "perm_read_sms", "perm_receive_sms", "perm_send_sms",
    "perm_boot_completed", "perm_system_alert", "perm_accessibility",
    "perm_get_accounts", "perm_record_audio", "perm_read_contacts",
    "perm_read_call_log", "perm_camera",
    "manifest_sms_filter", "manifest_boot_filter", "manifest_allow_backup",
    "manifest_exported_count", "manifest_exported_receivers",
    "manifest_exported_services", "manifest_exported_activities",
    "manifest_min_sdk", "manifest_target_sdk",
    "str_url_count", "str_ip_count", "str_banking_keywords",
    "cert_self_signed", "cert_is_debug", "cert_not_psb",
    "cert_validity_days", "cert_days_since_issued",
}


def _flag_name(feature: str) -> str:
    return (feature or "").split(":")[0].strip()


def _features_lookup(features: dict):
    """Return a helper that reads a named feature's value from the 52-vector."""
    names = (features or {}).get("feature_names") or []
    vector = (features or {}).get("feature_vector") or []

    def lookup(name, default=0.0):
        if name in names:
            idx = names.index(name)
            try:
                return float(vector[idx]) if idx < len(vector) else default
            except (TypeError, ValueError):
                return default
        return default

    return lookup


def _prefer_latest_analysis(job: dict | None, result: dict | None) -> bool:
    """Whether a superseded job record should defer to the latest analysis.

    A job document is an immutable record of one run, so re-uploading the same
    APK creates a new job. When that APK has since been re-analysed under the
    current scoring contract, the report must show the current verdict rather
    than the job-level one (which is how a genuine app kept displaying the old
    MEDIUM score on its earlier result link).
    """
    if not result or not cached_result_is_current(result):
        return False
    return not cached_result_is_current(job)


def _analyst_hint(static, twin, vt, ml, features, genai):
    """Flag likely ML false positives based on corroborating evidence.

    A MEDIUM/HIGH verdict is down-graded (as an *analyst hint*, never an
    automatic override) when the independent signals disagree: VirusTotal is
    clean, no C2/tampering is confirmed, the twin engine did not match, and the
    model's positive drivers are permission/infrastructure features.
    """
    risk = (ml or {}).get("risk_class") if isinstance(ml, dict) else None
    if risk not in ("MEDIUM", "HIGH", "CRITICAL"):
        return None

    vt = vt or {}
    twin = twin or {}
    ml = ml or {}
    feat_values = _features_lookup(features or {})

    vt_total = vt.get("total_engines") or 0
    vt_mal = vt.get("malicious_count") or 0
    vt_clean = vt_total > 0 and vt_mal == 0

    # c2_servers now also lists unconfirmed "suspicious" endpoints, so use the
    # engine's confirmed flag instead of mere list presence.
    c2_confirmed = feat_values("twin_c2_servers", 0) > 0 or bool(twin.get("c2_confirmed"))
    # tamper_risk_score is 0–100, not a probability (it used to be compared to
    # 0.5, which made every matched app look "tampered").
    tamper_high = (twin.get("tamper_risk_score") or 0) > 50
    twin_no_match = twin.get("status") in ("NO_MATCH", "DISABLED", None)

    shap = (ml.get("explanation") or {}).get("top_features") or []
    pos_drivers = [f for f in shap if (f.get("contribution") or 0) > 0.01]
    benign_drivers = [f for f in pos_drivers if _flag_name(f.get("feature")) in _FP_BENIGN_FEATURES]
    non_benign_drivers = [f for f in pos_drivers if _flag_name(f.get("feature")) not in _FP_BENIGN_FEATURES]

    # Strongest: clean VT, no confirmed C2/tamper, twin unmatched, and every
    # positive model driver is a permission/infrastructure feature.
    if vt_clean and not c2_confirmed and not tamper_high and twin_no_match and benign_drivers and not non_benign_drivers:
        names = ", ".join(_flag_name(f["feature"]) for f in benign_drivers[:4])
        return {
            "flag": "FALSE_POSITIVE",
            "level": "likely",
            "title": "Likely false positive",
            "reason": (
                f"Model scores {risk}, but VirusTotal is clean ({vt_mal}/{vt_total} engines) and no C2 "
                f"or tampering was confirmed. The score is driven by permission/infrastructure features "
                f"({names}) that legitimate apps may declare. Verify against the official source before blocking."
            ),
            "permission_driven": True,
            "vt_clean": True,
            "drivers": [_flag_name(f["feature"]) for f in benign_drivers[:6]],
        }

    # Weaker: clean VT and no hard malware signals, but the model is still elevated.
    if vt_clean and not c2_confirmed and not tamper_high and twin_no_match and risk in ("MEDIUM", "HIGH"):
        return {
            "flag": "FALSE_POSITIVE",
            "level": "possible",
            "title": "Possible false positive",
            "reason": (
                f"Model scores {risk} without confirmed C2 or tampering, and VirusTotal is clean "
                f"({vt_mal}/{vt_total} engines). Independent detection does not corroborate the ML verdict — "
                "treat with caution and confirm before blocking."
            ),
            "permission_driven": bool(benign_drivers),
            "vt_clean": True,
            "drivers": [_flag_name(f["feature"]) for f in benign_drivers[:6]],
        }

    return None


@router.get("/reports/{job_id}")
async def get_report(job_id: str):
    """Return the full analysis report for a job.

    Exposes Stages 1–9: intake, static analysis, app-twin detection,
    VirusTotal, feature extraction, ML risk scoring, GenAI narrative,
    knowledge graph and generated report artifacts.
    """
    async with get_db() as db:
        job = await db.jobs.find_one({"job_id": job_id})
        result = await db.analysis_results.find_one({"job_id": job_id})
        if not result and job and job.get("sha256"):
            # The same APK may have been re-analysed under a newer job.
            result = await db.analysis_results.find_one({"sha256": job["sha256"]})

    if not job:
        raise HTTPException(status_code=404, detail=f"Job {job_id} not found")

    sources = (result, job) if _prefer_latest_analysis(job, result) else (job, result)

    def _pick(*keys):
        for key in keys:
            for source in sources:
                val = (source or {}).get(key)
                if val:
                    return val
        return None

    return {
        "job_id": job_id,
        "status": job.get("status", "UNKNOWN"),
        "intake": _pick("intake"),
        "static": _pick("static"),
        "twin": _pick("twin"),
        "vt": _pick("vt"),
        "features": _pick("features"),
        "ml": _pick("ml"),
        "genai": _pick("genai"),
        "graph": _pick("graph"),
        "reports": _pick("reports"),
        "analyst_hint": _analyst_hint(
            _pick("static"), _pick("twin"), _pick("vt"),
            _pick("ml"), _pick("features"), _pick("genai"),
        ),
        "pending_stages": PENDING_STAGES,
    }


async def _resolve_artifact(job_id: str, kind: str) -> Path:
    """Locate a generated artifact (pdf | ioc_json | ioc_stix) on disk.

    Reads the report metadata from MongoDB, falling back to the conventional
    per-job reports directory so reports survive a DB re-seed.
    """
    async with get_db() as db:
        job = await db.jobs.find_one({"job_id": job_id})
        result = await db.analysis_results.find_one({"job_id": job_id})

    # Same precedence as get_report: a superseded job record defers to the
    # latest analysis, so its report link downloads the regenerated artifact.
    sources = (result, job) if _prefer_latest_analysis(job, result) else (job, result)

    key_map = {
        "pdf": "pdf_path",
        "ioc_json": "ioc_json_path",
        "ioc_stix": "ioc_stix_path",
    }
    candidates = []
    for source in sources:
        source = source or {}
        candidates.append((source.get("reports") or {}).get(key_map[kind]))
        # Conventional per-job layout, honouring APP_WORK_DIR (start.ps1
        # overrides the Linux default on Windows).
        source_job_id = source.get("job_id") or job_id
        candidates.append(str(Path(settings.app_work_dir) / source_job_id / "reports"
                          / _ARTIFACT_NAMES[kind].format(job_id=source_job_id)))

    for candidate in candidates:
        if candidate and Path(candidate).exists():
            return Path(candidate)
    raise HTTPException(status_code=404, detail=f"{kind} artifact not generated for job {job_id}")


@router.get("/reports/{job_id}/pdf")
async def download_pdf(job_id: str):
    """Download the CERT-In-ready PDF threat report for a completed job."""
    path = await _resolve_artifact(job_id, "pdf")
    return FileResponse(
        path,
        media_type="application/pdf",
        filename=path.name,
    )


@router.get("/reports/{job_id}/ioc")
async def download_ioc(
    job_id: str,
    format: str = Query("json", pattern="^(json|stix)$"),
):
    """Download the IOC bundle (JSON for SIEM ingestion, or STIX 2.1)."""
    kind = "ioc_stix" if format == "stix" else "ioc_json"
    path = await _resolve_artifact(job_id, kind)
    return FileResponse(path, media_type="application/json", filename=path.name)
