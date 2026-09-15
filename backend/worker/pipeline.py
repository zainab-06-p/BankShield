import asyncio
import datetime
import shutil
import sys
import zipfile
from pathlib import Path

# Celery's console script removes the CWD from sys.path after ``-A``
# resolution, so ``pipeline`` (a top-level package in the repo root) is not
# importable by a worker unless it is explicitly on the path. Insert the
# project root defensively so the worker works however it is launched.
_PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

from celery import current_task
from loguru import logger

from backend.config import settings
from backend.database import get_sync_db
from pipeline.stage2_static.cert_analyzer import CertificateAnalyzer
from pipeline.stage2_static.decompiler import Decompiler
from pipeline.stage2_static.manifest_parser import ManifestParser
from pipeline.stage2_static.permission_analyzer import classify_permissions
from pipeline.stage2_static.string_extractor import StringExtractor
from pipeline.stage3_twin.engine import AppTwinEngine
from pipeline.stage4_vt.vt_client import run_stage4_vt
from pipeline.stage5_features.extractor import (
    FEATURE_NAMES,
    FeatureExtractor,
    validate_feature_vector,
)
from pipeline.stage6_ml.explainer import explain as explain_ml
from pipeline.stage6_ml.predictor import MODEL_DIR, predict as predict_ml
from pipeline.stage7_genai.narrative import run_stage7_genai
from pipeline.stage8_graph.runner import run_stage8_graph
from pipeline.stage9_report.runner import run_stage9_report

PENDING_STAGES = []


def _now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def _update_progress(stage_num: int, stage_name: str, progress: int, message: str = "") -> None:
    """Update Celery task state for frontend polling."""
    if not current_task:
        return
    current_task.update_state(
        state="PROGRESS",
        meta={
            "stage_num": stage_num,
            "stage": stage_name,
            "progress": progress,
            "message": message,
        },
    )


def check_cache(sha256: str) -> dict | None:
    """Return cached analysis result if this APK was previously analyzed.

    Stage 1 requirement: avoid redundant processing when the same APK
    (identified by its SHA-256) has already been analyzed.
    """
    return get_sync_db()["analysis_results"].find_one({"sha256": sha256})


def _count_dex_files(apk_path: str) -> int:
    """Count classes*.dex entries inside the APK archive."""
    with zipfile.ZipFile(apk_path, "r") as zf:
        entries = set(zf.namelist())
    return sum(1 for e in entries if e.startswith("classes") and e.endswith(".dex"))


# ─────────────────────────────────────────────────────────────────────────────
# STAGE 1 — APK Intake & Validation
# ─────────────────────────────────────────────────────────────────────────────
def run_stage1_intake(apk_path: str, job_id: str, file_name: str, hashes: dict) -> dict:
    """
    Validation + hashing already occur synchronously at upload time
    (see backend/api/upload.py). This worker step completes the intake
    record: DEX count, queueing metadata, cache hit flag, and persistence
    of the Stage 1 output schema into MongoDB.
    """
    db = get_sync_db()

    cache_hit = check_cache(hashes["sha256"]) is not None

    intake = {
        "stage": "INTAKE",
        "status": "PASSED",
        "file_name": file_name,
        "md5": hashes["md5"],
        "sha1": hashes["sha1"],
        "sha256": hashes["sha256"],
        "file_size_bytes": hashes["file_size_bytes"],
        "dex_count": _count_dex_files(apk_path),
        "cache_hit": cache_hit,
        "job_id": job_id,
        "queued_at": _now_iso(),
    }

    db["jobs"].update_one(
        {"job_id": job_id},
        {"$set": {
            "status": "PROCESSING",
            "current_stage": "INTAKE",
            "stage_number": 1,
            "progress": 8,
            "intake": intake,
            "updated_at": _now_iso(),
        }},
    )

    logger.success(f"Stage 1 (INTAKE) completed for job {job_id}")
    return intake


# ─────────────────────────────────────────────────────────────────────────────
# STAGE 2 — Static Analysis
# ─────────────────────────────────────────────────────────────────────────────
def run_stage2_static(apk_path: str, work_dir: str) -> dict:
    """
    Extract all observable properties of the APK without executing it:
    manifest, permissions, signing certificate, and hardcoded strings.

    Apktool and JADX are used when available on PATH; when they are missing,
    the manifest and strings are decoded/read directly from the APK archive
    (binary AXML + dex string tables) so static analysis still completes.
    """
    decompiler = Decompiler(work_dir)

    apktool_out = None
    if shutil.which("apktool"):
        try:
            apktool_out = decompiler.decompile_apktool(apk_path)
        except Exception as e:
            logger.warning(f"Apktool failed ({e}); analyzing APK directly (no smali decompile)")
    if shutil.which("jadx"):
        try:
            decompiler.decompile_jadx(apk_path)
        except Exception as e:
            logger.warning(f"JADX failed ({e}); skipping source decompilation")

    source = str(apktool_out) if apktool_out else apk_path
    manifest = ManifestParser().parse(source)
    permissions = classify_permissions(manifest["permissions"])
    certificate = CertificateAnalyzer().analyze(apk_path)
    strings = StringExtractor().extract(source)

    return {
        "manifest": manifest,
        "permissions": permissions,
        "certificate": certificate,
        "strings": strings,
    }


# ─────────────────────────────────────────────────────────────────────────────
# STAGE 3 — App Twin Detection
# ─────────────────────────────────────────────────────────────────────────────
def run_stage3_twin(apk_path: str, static: dict, work_dir: str) -> dict:
    """Compare the suspicious APK against the PSB reference registry."""
    engine = AppTwinEngine()
    return engine.analyze(apk_path, static, work_dir)


# ─────────────────────────────────────────────────────────────────────────────
# STAGE 4 — VirusTotal Reputation Lookup
# ─────────────────────────────────────────────────────────────────────────────
def run_stage4_vt_stage(sha256: str) -> dict:
    """Query VirusTotal for the APK's SHA-256 reputation (supporting signal).

    Handled entirely inside ``pipeline.stage4_vt``; a missing key or a
    downstream API error is recorded as a non-COMPLETED status rather than
    failing the job — VirusTotal is an enrichment, not a gate.
    """
    return run_stage4_vt(sha256)


# ─────────────────────────────────────────────────────────────────────────────
# STAGE 5 — Feature Extraction & Normalization
# ─────────────────────────────────────────────────────────────────────────────
def run_stage5_features(static: dict, twin: dict, dynamic: dict | None = None) -> dict:
    """Fold Stages 2–4 output into the normalized 52-feature vector.

    The dynamic sandbox is not wired into this pipeline yet, so ``dynamic``
    is passed through as ``None`` and the 12 dynamic slots normalize to zero.
    The feature vector is validated before persistence so a corrupted stage
    output fails the job loudly instead of silently poisoning the ML stage.
    """
    extractor = FeatureExtractor()
    vector = extractor.extract(static, twin, dynamic)
    validate_feature_vector(vector)

    return {
        "status": "COMPLETED",
        "total_features": int(vector.shape[0]),
        "feature_names": FEATURE_NAMES,
        "feature_vector": [round(float(v), 6) for v in vector.tolist()],
        "extracted_at": _now_iso(),
    }


# ─────────────────────────────────────────────────────────────────────────────
# STAGE 6 — ML Risk Scoring
# ─────────────────────────────────────────────────────────────────────────────
def run_stage6_ml(features: dict) -> dict:
    """Score the 52-feature vector into a 4-class risk verdict.

    Uses the stacked ensemble (RF + XGB + logistic meta-learner). If the
    trained artifacts are missing or cannot be loaded, a transparent
    rule-based scorer is used instead — the score always includes a
    ``method`` field so downstream consumers can see which path produced it.
    """
    prediction = predict_ml(features["feature_vector"])
    explanation = explain_ml(features["feature_vector"], MODEL_DIR)
    model_meta = {
        "risk_class": prediction["risk_class"],
        "confidence": prediction["confidence"],
        "probabilities": prediction["probabilities"],
        "method": prediction["method"],
        "model_version": prediction.get("model_version"),
        "scored_at": _now_iso(),
    }
    if explanation is not None:
        model_meta["explanation"] = explanation

    return {"status": "COMPLETED", **model_meta}


# ─────────────────────────────────────────────────────────────────────────────
# STAGE 7 — GenAI Narrative
# ─────────────────────────────────────────────────────────────────────────────
def run_stage7_genai_stage(analysis: dict) -> dict:
    """Generate the plain-English threat narrative for the analysis bundle.

    Wrapper for the async orchestrator so the pipeline can drive it through
    ``asyncio.to_thread`` exactly like the other synchronous stages. The
    narrative is always produced: via a local Ollama model when
    ``enable_genai`` is on and reachable, otherwise via the deterministic
    evidence-driven template. ``method`` / ``fallback_reason`` disclose the
    path used.
    """
    return asyncio.run(run_stage7_genai(analysis))


# ─────────────────────────────────────────────────────────────────────────────
# PIPELINE ORCHESTRATION
# ─────────────────────────────────────────────────────────────────────────────
async def run_full_pipeline(apk_path: str, job_id: str, file_name: str, hashes: dict) -> dict:
    """
    Orchestrates the analysis pipeline.

    Stages 1 (Intake & Validation), 2 (Static Analysis), 3 (App Twin
    Detection), 4 (VirusTotal Lookup), 5 (Feature Extraction), 6 (ML Risk
    Scoring) and 7 (GenAI Narrative) are implemented end-to-end. Remaining
    stages are declared for progress reporting and are wired in as they land.
    """
    db = get_sync_db()
    work_dir = Path(settings.app_work_dir) / job_id
    work_dir.mkdir(parents=True, exist_ok=True)

    analysis = {"job_id": job_id}

    try:
        # ── STAGE 1: Intake & Validation ───────────────────────────────
        _update_progress(1, "INTAKE", 5, "Validating APK and computing hashes...")
        intake = await asyncio.to_thread(
            run_stage1_intake, apk_path, job_id, file_name, hashes
        )
        analysis["intake"] = intake

        # ── STAGE 2: Static Analysis ───────────────────────────────────
        _update_progress(2, "STATIC_ANALYSIS", 15, "Decompiling APK with Apktool + JADX...")
        static = await asyncio.to_thread(run_stage2_static, apk_path, str(work_dir))
        analysis["static"] = static

        _update_progress(2, "STATIC_ANALYSIS", 40, "Parsing manifest, permissions, certificate, strings...")

        # ── STAGE 3: App Twin Detection ────────────────────────────────
        _update_progress(3, "TWIN_DETECTION", 50, "Comparing against real PSB apps...")
        if settings.enable_twin_engine:
            twin = await asyncio.to_thread(
                run_stage3_twin, apk_path, static, str(work_dir)
            )
            analysis["twin"] = twin
        else:
            twin = {"status": "DISABLED"}
            analysis["twin"] = twin

        # ── STAGE 4: VirusTotal Reputation Lookup ──────────────────────
        _update_progress(4, "VIRUSTOTAL", 60, "Querying VirusTotal for SHA-256 reputation...")
        vt = await asyncio.to_thread(run_stage4_vt_stage, hashes["sha256"])
        analysis["vt"] = vt

        # ── STAGE 5: Feature Extraction & Normalization ─────────────────
        _update_progress(5, "FEATURE_EXTRACTION", 72, "Building 52-feature vector...")
        # Only pass dynamic sandbox data when the dynamic stage is actually
        # deployed. When dynamic analysis is disabled the 12 dynamic feature
        # slots must be zero-filled — passing analysis.get("dynamic") could
        # leak a stale non-None dict and produce spurious non-zero values
        # (e.g. dyn_data_sent_kb) that skew the ML score.
        dynamic_data = analysis.get("dynamic") if settings.enable_dynamic_analysis else None
        features = await asyncio.to_thread(
            run_stage5_features, static, twin, dynamic_data
        )
        analysis["features"] = features

        # ── STAGE 6: ML Risk Scoring ────────────────────────────────────
        _update_progress(6, "ML_SCORING", 82, "Scoring app with ML risk model...")
        if settings.enable_ml_scoring and features.get("status") == "COMPLETED":
            ml = await asyncio.to_thread(run_stage6_ml, features)
            analysis["ml"] = ml

            # ── VT-clean dampener ────────────────────────────────────────
            # If VirusTotal gives 0 detections from ≥50 engines AND the ML
            # model returned HIGH or CRITICAL, the app is very likely a
            # false positive (legitimate app whose feature profile resembles
            # malware but is globally clean). Downgrade to MEDIUM and record
            # the override transparently so analysts know why.
            # This guards against the class of false positives caused by real
            # banking apps (e.g. vendor-signed PSBs not yet in the registry)
            # that have SMS permissions + banking keywords but zero VT hits.
            vt_for_dampener = analysis.get("vt", {})
            vt_is_clean = (
                vt_for_dampener.get("status") == "COMPLETED"
                and vt_for_dampener.get("malicious_count", 999) == 0
                and vt_for_dampener.get("suspicious_count", 999) == 0
                and vt_for_dampener.get("total_engines", 0) >= 50
            )
            twin_no_match = twin.get("status") in ("NO_MATCH", "DISABLED")

            if vt_is_clean and ml.get("risk_class") in ("HIGH", "CRITICAL"):
                # VT-clean + HIGH/CRITICAL: likely a legitimate app whose
                # static features resemble malware (e.g. vendor-signed PSB app
                # not yet in the registry). Downgrade to MEDIUM.
                original_class = ml["risk_class"]
                ml["risk_class"] = "MEDIUM"
                ml["vt_clean_override"] = True
                ml["vt_clean_override_reason"] = (
                    f"Downgraded from {original_class}: "
                    f"0/{vt_for_dampener['total_engines']} VT engines flagged — "
                    "app is globally clean; likely a legitimate app whose static "
                    "features resemble malware (e.g. vendor-signed PSB app not "
                    "yet in the registry). Add to psb_registry.json and retrain "
                    "to permanently resolve."
                )
                logger.warning(
                    f"VT-clean dampener fired for job {job_id}: "
                    f"{original_class} → MEDIUM "
                    f"(0/{vt_for_dampener['total_engines']} VT detections)"
                )
                analysis["ml"] = ml

            elif vt_is_clean and ml.get("risk_class") == "MEDIUM" and twin_no_match:
                # VT-clean + MEDIUM + no twin match: the app is not
                # impersonating any known bank, and every AV engine passes it
                # clean. Downgrade to LOW — this covers the false-positive
                # case of a legitimate non-bank app (e.g. a utility with SMS
                # permission) that scores MEDIUM on static signals alone.
                ml["risk_class"] = "LOW"
                ml["vt_clean_override"] = True
                ml["vt_clean_override_reason"] = (
                    "Downgraded from MEDIUM: "
                    f"0/{vt_for_dampener['total_engines']} VT engines flagged "
                    "AND twin engine found no PSB match — app is globally "
                    "clean and not impersonating a bank."
                )
                logger.warning(
                    f"VT-clean dampener (MEDIUM→LOW) fired for job {job_id}: "
                    f"0/{vt_for_dampener['total_engines']} VT detections, "
                    "no twin match"
                )
                analysis["ml"] = ml
        else:
            ml = {"status": "DISABLED"}
            analysis["ml"] = ml

        # ── STAGE 7: GenAI Narrative ─────────────────────────────────────
        _update_progress(7, "GENAI_NARRATIVE", 88, "Writing threat narrative...")
        genai = await asyncio.to_thread(run_stage7_genai_stage, analysis)
        analysis["genai"] = genai

        # ── STAGE 8: Knowledge Graph (Neo4j) ─────────────────────────────
        _update_progress(8, "KNOWLEDGE_GRAPH", 94, "Linking to fraud campaign graph...")
        graph = await asyncio.to_thread(
            run_stage8_graph,
            analysis,
            uri=settings.neo4j_uri,
            user=settings.neo4j_user,
            password=settings.neo4j_password,
            timeout=settings.neo4j_timeout_seconds,
            enabled=settings.enable_knowledge_graph,
        )
        analysis["graph"] = graph

        # ── STAGE 9: Report Generation ───────────────────────────────────
        _update_progress(9, "REPORT_GENERATION", 98, "Generating PDF report & IOCs...")
        report_dir = str(work_dir / "reports")
        reports = await asyncio.to_thread(run_stage9_report, analysis, report_dir=report_dir)
        analysis["reports"] = reports

        db["jobs"].update_one(
            {"job_id": job_id},
            {"$set": {
                "status": "COMPLETED",
                "current_stage": "REPORT_GENERATION",
                "stage_number": 9,
                "progress": 100,
                "static": static,
                "twin": twin,
                "vt": vt,
                "features": features,
                "ml": ml,
                "genai": genai,
                "graph": graph,
                "reports": reports,
                "updated_at": _now_iso(),
            }},
        )

        db["analysis_results"].replace_one(
            {"sha256": hashes["sha256"]},
            {
                "job_id": job_id,
                "sha256": hashes["sha256"],
                "file_name": file_name,
                "intake": intake,
                "static": static,
                "twin": twin,
                "vt": vt,
                "features": features,
                "ml": ml,
                "genai": genai,
                "graph": graph,
                "reports": reports,
                "completed_at": _now_iso(),
            },
            upsert=True,
        )

        analysis["pending_stages"] = PENDING_STAGES
        _update_progress(9, "COMPLETED", 100, "Analysis complete.")
        logger.success(
            f"Pipeline completed for job {job_id}. Package: "
            f"{static.get('manifest', {}).get('package_name', 'unknown')} — "
            f"{features['total_features']}-feature vector scored as "
            f"{ml.get('risk_class', 'n/a')} ({ml.get('method', 'n/a')}); "
            f"narrative via {genai.get('method', 'n/a')}; "
            f"graph {graph.get('status', 'n/a')}; "
            f"report {reports.get('status', 'n/a')}"
        )
        return analysis

    except Exception as e:
        logger.error(f"Pipeline failed for job {job_id}: {e}")
        db["jobs"].update_one(
            {"job_id": job_id},
            {"$set": {"status": "FAILED", "error": str(e), "updated_at": _now_iso()}},
        )
        raise

    finally:
        # Cleanup decompiled output to save disk space (keep APK + results).
        for sub in ("apktool_out", "jadx_out"):
            p = work_dir / sub
            if p.exists():
                shutil.rmtree(p)
