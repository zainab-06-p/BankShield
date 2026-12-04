import datetime
import ipaddress
import os
import socket
import uuid
from pathlib import Path
from urllib.parse import urlparse

import aiofiles
import httpx
from fastapi import APIRouter, Body, File, HTTPException, UploadFile
from fastapi.responses import JSONResponse
from loguru import logger

from backend.config import settings
from backend.database import get_db
from backend.worker.tasks import run_analysis_pipeline
from pipeline.stage1_intake.hasher import compute_hashes
from pipeline.stage1_intake.validator import ApkValidationError, ApkValidator

router = APIRouter()

_ALLOWED_SCHEMES = {"http", "https"}


def _now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


async def _validate_and_queue(save_path: Path, job_id: str, file_name: str):
    """Validate, cache-check and queue a saved APK. Returns the HTTP response.

    Shared by file-upload and URL-intake paths so both flows behave identically.
    """
    validator = ApkValidator(max_size_bytes=settings.app_max_apk_size_mb * 1024 * 1024)
    try:
        validator.validate(str(save_path))
    except ApkValidationError as e:
        os.unlink(save_path)
        logger.warning(f"Rejected {file_name}: {e}")
        raise HTTPException(status_code=400, detail=str(e))

    hashes = compute_hashes(str(save_path))

    now = _now_iso()
    job_doc = {
        "job_id": job_id,
        "status": "QUEUED",
        "current_stage": "INTAKE",
        "stage_number": 1,
        "progress": 0,
        "file_name": file_name,
        "sha256": hashes["sha256"],
        "cache_hit": False,
        "created_at": now,
        "updated_at": now,
    }

    try:
        async with get_db() as db:
            cached = await db.analysis_results.find_one({"sha256": hashes["sha256"]})
    except Exception as db_err:
        if save_path.exists():
            os.unlink(save_path)
        logger.error(f"MongoDB unreachable during cache check: {db_err}")
        raise HTTPException(
            status_code=503,
            detail="Database unavailable. Please ensure MongoDB is installed and running on localhost:27017. "
                   "Download from: https://www.mongodb.com/try/download/community",
        )

    from pipeline.stage5_features.schema import has_current_schema
    from pipeline.stage6_ml.predictor import cached_result_is_current
    if cached and not has_current_schema(cached.get("features")):
        cached = None  # Reanalyse old-schema results instead of bypassing the new model contract.

    # Pre-fix rule-based results have no explicit `ml.score`; their verdicts were
    # produced by the permission-gated scorer (real banks looked MEDIUM). Serve
    # them from cache only if they were produced by the current scoring contract.
    if cached and not cached_result_is_current(cached):
        logger.info("Cached result predates the corroboration-gated scorer; re-analysing")
        cached = None

    if cached:
        # Return the previously computed results — no re-analysis.
        # Reuse the canonical (original) job id so /reports/{id} and
        # /graph/apk/{sha} resolve to the full, persisted result set.
        canonical_job_id = cached.get("job_id") or job_id
        await db.jobs.update_one(
            {"job_id": canonical_job_id},
            {
                "$set": {
                    "status": "COMPLETED",
                    "progress": 100,
                    "cache_hit": True,
                    "file_name": file_name,
                    "updated_at": now,
                }
            },
        )
        os.unlink(save_path)
        logger.info(f"Cache hit for {file_name} ({hashes['sha256'][:12]}...) — returning cached result")
        return JSONResponse({
            "job_id": canonical_job_id,
            "status": "COMPLETED",
            "message": "APK already analyzed. Returning cached result.",
            "sha256": hashes["sha256"],
            "file_name": file_name,
            "file_size_bytes": hashes["file_size_bytes"],
            "cache_hit": True,
            "intake": cached.get("intake"),
            "static": cached.get("static"),
            "twin": cached.get("twin"),
            "vt": cached.get("vt"),
            "graph": cached.get("graph"),
            "reports": cached.get("reports"),
        })

    try:
        async with get_db() as db:
            await db.jobs.insert_one(job_doc)
    except Exception as db_err:
        if save_path.exists():
            os.unlink(save_path)
        logger.error(f"MongoDB unreachable during job insert: {db_err}")
        raise HTTPException(
            status_code=503,
            detail="Database unavailable. Please ensure MongoDB is installed and running on localhost:27017. "
                   "Download from: https://www.mongodb.com/try/download/community",
        )

    try:
        run_analysis_pipeline.apply_async(
            args=[str(save_path), job_id, file_name, hashes],
            task_id=job_id,
            queue="analysis",
        )
    except Exception as e:
        # Broker (Redis) unreachable — fail the job with a clear message.
        async with get_db() as db:
            await db.jobs.update_one(
                {"job_id": job_id},
                {"$set": {"status": "FAILED", "error": f"Task queue unavailable: {e}", "updated_at": _now_iso()}},
            )
        logger.error(f"Failed to queue job {job_id}: {e}")
        raise HTTPException(
            status_code=503,
            detail=f"Analysis queue unavailable. Ensure Redis/Celery worker is running: {e}",
        )

    return JSONResponse({
        "job_id": job_id,
        "status": "QUEUED",
        "message": "APK accepted for analysis. Poll /api/jobs/{job_id} for status.",
        "sha256": hashes["sha256"],
        "file_name": file_name,
        "file_size_bytes": hashes["file_size_bytes"],
        "cache_hit": False,
    })


@router.post("/apk/upload")
async def upload_apk(file: UploadFile = File(...)):
    """
    Upload an APK for threat analysis.

    Stage 1 flow:
      1. Stream the upload to disk (UUID filename — original name kept for display only).
      2. Validate it is a genuine, non-corrupted APK (libmagic + ZIP integrity).
      3. Compute MD5/SHA1/SHA256 hashes.
      4. Cache check: if this APK (by SHA-256) was analyzed before, return the
         cached result — no redundant re-analysis.
      5. Otherwise queue the analysis job via Celery.

    Returns a job_id for polling /api/jobs/{job_id}.
    """
    job_id = f"job-{uuid.uuid4().hex[:12]}"
    upload_dir = Path(settings.app_upload_dir)
    upload_dir.mkdir(parents=True, exist_ok=True)

    save_path = upload_dir / f"{job_id}.apk"

    # 1. Stream file to disk
    async with aiofiles.open(save_path, "wb") as f:
        while chunk := await file.read(65536):
            await f.write(chunk)

    # 2–5. Validate, cache-check and queue
    return await _validate_and_queue(save_path, job_id, file.filename)


def _validate_url(url: str) -> str:
    """Basic URL checks: scheme, host presence, and SSRF guard."""
    parsed = urlparse(url)
    if parsed.scheme not in _ALLOWED_SCHEMES:
        raise HTTPException(status_code=400, detail="Only http:// and https:// URLs are supported.")
    if not parsed.hostname:
        raise HTTPException(status_code=400, detail="URL must include a hostname.")

    if settings.app_allow_private_url_hosts:
        return url

    try:
        infos = socket.getaddrinfo(parsed.hostname, None, proto=socket.IPPROTO_TCP)
    except socket.gaierror:
        raise HTTPException(status_code=400, detail=f"Could not resolve host '{parsed.hostname}'.")

    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if (ip.is_private or ip.is_loopback or ip.is_link_local
                or ip.is_reserved or ip.is_multicast or ip.is_unspecified):
            raise HTTPException(
                status_code=400,
                detail=f"URL resolves to a non-public address ({ip}) — refused as an SSRF guard. "
                       "Set APP_ALLOW_PRIVATE_URL_HOSTS=true to allow it.",
            )
    return url


@router.post("/apk/from-url")
async def ingest_apk_from_url(url: str = Body(..., embed=True)):
    """
    Download and analyze an APK from a public URL.

    The file is streamed to disk with a size limit, validated as a genuine APK,
    then fed through the same intake → cache-check → Celery queue as a file upload.
    """
    url = _validate_url(url)

    file_name = os.path.basename(urlparse(url).path) or "remote.apk"
    if not file_name.lower().endswith(".apk"):
        file_name = f"{file_name}.apk"

    job_id = f"job-{uuid.uuid4().hex[:12]}"
    upload_dir = Path(settings.app_upload_dir)
    upload_dir.mkdir(parents=True, exist_ok=True)
    save_path = upload_dir / f"{job_id}.apk"

    max_bytes = settings.app_max_apk_size_mb * 1024 * 1024
    try:
        async with httpx.AsyncClient(timeout=settings.app_url_download_timeout_seconds, follow_redirects=True) as client:
            async with client.stream("GET", url) as resp:
                if resp.status_code >= 400:
                    raise HTTPException(
                        status_code=502,
                        detail=f"Download failed: remote server returned HTTP {resp.status_code}.",
                    )
                content_type = resp.headers.get("content-type", "")
                if "html" in content_type.lower():
                    raise HTTPException(status_code=400, detail="URL returned HTML — not an APK download link.")
                total = 0
                async with aiofiles.open(save_path, "wb") as f:
                    async for chunk in resp.aiter_bytes(65536):
                        total += len(chunk)
                        if total > max_bytes:
                            os.unlink(save_path)
                            raise HTTPException(
                                status_code=400,
                                detail=f"Downloaded APK exceeds the {settings.app_max_apk_size_mb} MB limit.",
                            )
                        await f.write(chunk)
    except httpx.HTTPError as e:
        os.unlink(save_path)
        logger.warning(f"URL download failed for {url}: {e}")
        raise HTTPException(status_code=502, detail=f"Could not download APK from URL: {e}")

    if not save_path.exists() or save_path.stat().st_size == 0:
        os.unlink(save_path)
        raise HTTPException(status_code=400, detail="Downloaded file is empty.")

    logger.info(f"Downloaded {file_name} from {url} ({save_path.stat().st_size} bytes)")
    return await _validate_and_queue(save_path, job_id, file_name)
