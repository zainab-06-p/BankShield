from fastapi import APIRouter, HTTPException, Query
from loguru import logger

from backend.database import get_db

router = APIRouter()


@router.get("/search")
async def search(
    q: str = Query("", min_length=0),
    limit: int = Query(25, ge=1, le=100),
):
    """Search past analyses by package name, file name, hash or job id.

    Queries the ``analysis_results`` collection in MongoDB; results are
    sorted newest-first and trimmed to the fields a result list needs.
    An empty query returns the most recent analyses (useful for dashboards).
    """
    q = q.strip()
    if q:
        regex = {"$regex": q, "$options": "i"}
        query = {
            "$or": [
                {"file_name": regex},
                {"sha256": regex},
                {"intake.file_name": regex},
                {"intake.sha256": regex},
                {"intake.md5": regex},
                {"intake.sha1": regex},
                {"static.manifest.package_name": regex},
                {"job_id": regex},
            ]
        }
    else:
        query = {}

    async with get_db() as db:
        cursor = (
            db.analysis_results.find(query)
            .sort("completed_at", -1)
            .limit(limit)
        )
        docs = [doc async for doc in cursor]

    results = []
    for doc in docs:
        intake = doc.get("intake") or {}
        static = doc.get("static") or {}
        manifest = static.get("manifest") or {}
        twin = doc.get("twin") or {}
        ml = doc.get("ml") or {}
        results.append({
            "job_id": doc.get("job_id"),
            "sha256": doc.get("sha256"),
            "file_name": doc.get("file_name") or intake.get("file_name"),
            "package_name": manifest.get("package_name"),
            "risk_class": ml.get("risk_class") or twin.get("risk_classification") or "UNKNOWN",
            "tamper_risk_score": twin.get("tamper_risk_score", 0),
            "twin_reference_available": twin.get("reference_available"),
            "confidence": ml.get("confidence", 0),
            "score": ml.get("score"),
            "method": ml.get("method"),
            "confidence_kind": ml.get("confidence_kind"),
            "completed_at": doc.get("completed_at"),
            "cache_hit": intake.get("cache_hit", False),
            "result_url": f"/api/reports/{doc.get('job_id')}",
        })

    logger.info(f"Search for '{q}' returned {len(results)} result(s)")
    return {"query": q, "count": len(results), "results": results}