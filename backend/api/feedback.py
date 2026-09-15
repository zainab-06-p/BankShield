import datetime

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field
from loguru import logger

from backend.database import get_db

router = APIRouter()


class FeedbackRequest(BaseModel):
    job_id: str = Field(..., min_length=1)
    analyst_verdict: str = Field(..., pattern="^(BENIGN|SUSPICIOUS|MALICIOUS|UNCERTAIN)$")
    analyst_notes: str = ""


def _now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


@router.post("/feedback")
async def submit_feedback(payload: FeedbackRequest):
    """Record analyst feedback on a completed analysis.

    The feedback joins to the analysis result by job id (and inherits the
    APK's SHA-256) so the continuous-learning loop can later re-train the
    ML stage (Stage 6) on analyst-labelled ground truth.
    """
    async with get_db() as db:
        job = await db.jobs.find_one({"job_id": payload.job_id})
        result = await db.analysis_results.find_one({"job_id": payload.job_id})
        if not job and not result:
            raise HTTPException(status_code=404, detail=f"Job {payload.job_id} not found")

        sha256 = None
        ml_risk = None
        for doc in (result, job):
            if not doc:
                continue
            sha256 = sha256 or doc.get("sha256")
            ml_doc = doc.get("ml") or {}
            ml_risk = ml_risk or ml_doc.get("risk_class")

        feedback = {
            "job_id": payload.job_id,
            "apk_sha256": sha256,
            "analyst_verdict": payload.analyst_verdict,
            "analyst_notes": payload.analyst_notes,
            "ml_risk_class": ml_risk,
            "submitted_at": _now_iso(),
            "status": "PENDING_USE",
        }
        await db.feedback.insert_one(feedback)

        await db.jobs.update_one(
            {"job_id": payload.job_id},
            {"$set": {"has_feedback": True, "updated_at": _now_iso()}},
        )

    logger.info(f"Feedback recorded for job {payload.job_id}: {payload.analyst_verdict}")
    return {
        "status": "OK",
        "job_id": payload.job_id,
        "apk_sha256": sha256,
        "feedback_id": str(feedback.get("_id")) if feedback.get("_id") else None,
        "message": "Feedback recorded for the analyst learning loop.",
    }