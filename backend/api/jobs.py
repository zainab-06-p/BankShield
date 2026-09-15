from celery.result import AsyncResult
from fastapi import APIRouter, HTTPException

from backend.database import get_db
from backend.worker.celery_app import celery_app

router = APIRouter()

TOTAL_STAGES = 9

STAGE_KEYS = ["intake", "static", "twin", "vt", "features", "ml", "genai", "graph", "reports"]


def _stage_map(job: dict) -> dict:
    """Build a {stage_key: {status, detail}} map from the persisted job doc."""
    stages = {}
    for key in STAGE_KEYS:
        val = job.get(key)
        if not isinstance(val, dict):
            continue
        # a persisted stage doc without an explicit status was written after
        # successful completion (e.g. static analysis) -> mark COMPLETED
        status = val.get("status", "COMPLETED")
        stages[key] = {
            "status": status,
            "detail": val.get("detail") or val.get("message") or val.get("error"),
        }
    return stages


@router.get("/jobs/{job_id}")
async def get_job_status(job_id: str):
    """
    Poll analysis job status.

    The persistent source of truth is MongoDB (jobs collection), written by
    the worker as stages complete. Celery is consulted for in-flight progress.
    """
    async with get_db() as db:
        job = await db.jobs.find_one({"job_id": job_id})

    if job:
        status = job.get("status")
        if status == "COMPLETED":
            return {
                "job_id": job_id,
                "status": "COMPLETED",
                "progress": 100,
                "current_stage": job.get("current_stage", "REPORT_GENERATION"),
                "stage_number": job.get("stage_number", 9),
                "total_stages": TOTAL_STAGES,
                "message": "All nine analysis stages complete: intake, static analysis, app twin detection, VirusTotal lookup, feature extraction, ML risk scoring, GenAI narrative, knowledge graph and report generation.",
                "intake": job.get("intake"),
                "static": job.get("static"),
                "twin": job.get("twin"),
                "vt": job.get("vt"),
                "features": job.get("features"),
                "ml": job.get("ml"),
                "genai": job.get("genai"),
                "graph": job.get("graph"),
                "reports": job.get("reports"),
                "cache_hit": job.get("cache_hit", False),
                "stages": _stage_map(job),
                "result_url": f"/api/reports/{job_id}",
            }
        if status == "PROCESSING" or status == "QUEUED":
            return {
                "job_id": job_id,
                "status": status,
                "progress": job.get("progress", 0),
                "current_stage": job.get("current_stage", "QUEUED"),
                "stage_number": job.get("stage_number", 0),
                "total_stages": TOTAL_STAGES,
                "message": job.get("message", ""),
                "stages": _stage_map(job),
            }
        if status == "FAILED":
            return {
                "job_id": job_id,
                "status": "FAILED",
                "progress": job.get("progress", 0),
                "total_stages": TOTAL_STAGES,
                "error": job.get("error", "Analysis failed"),
            }

    task = AsyncResult(job_id, app=celery_app)

    if task.state == "PENDING":
        return {
            "job_id": job_id,
            "status": "QUEUED",
            "progress": 0,
            "total_stages": TOTAL_STAGES,
        }

    if task.state == "PROGRESS":
        info = task.info or {}
        return {
            "job_id": job_id,
            "status": "PROCESSING",
            "current_stage": info.get("stage", "Unknown"),
            "stage_number": info.get("stage_num", 0),
            "total_stages": TOTAL_STAGES,
            "progress": info.get("progress", 0),
            "message": info.get("message", ""),
        }

    if task.state == "SUCCESS":
        result = task.result or {}
        return {
            "job_id": job_id,
            "status": "COMPLETED",
            "progress": 100,
            "current_stage": result.get("reports", {}).get("status") == "COMPLETED"
                and "REPORT_GENERATION" or result.get("graph", {}).get("status") == "COMPLETED"
                and "KNOWLEDGE_GRAPH" or "GENAI_NARRATIVE",
            "stage_number": 9,
            "total_stages": TOTAL_STAGES,
            "message": "All nine analysis stages complete.",
            "intake": result.get("intake"),
            "static": result.get("static"),
            "twin": result.get("twin"),
            "vt": result.get("vt"),
            "features": result.get("features"),
            "ml": result.get("ml"),
            "genai": result.get("genai"),
            "graph": result.get("graph"),
            "reports": result.get("reports"),
            "result_url": f"/api/reports/{job_id}",
        }

    if task.state == "FAILURE":
        return {
            "job_id": job_id,
            "status": "FAILED",
            "progress": 0,
            "total_stages": TOTAL_STAGES,
            "error": str(task.info),
        }

    raise HTTPException(status_code=404, detail=f"Job {job_id} not found")
