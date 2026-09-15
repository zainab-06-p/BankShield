import asyncio

from celery import shared_task
from loguru import logger

from backend.worker.pipeline import run_full_pipeline


@shared_task(name="analysis.run_pipeline", bind=True)
def run_analysis_pipeline(self, apk_path: str, job_id: str, file_name: str, hashes: dict) -> dict:
    """Celery task entry point for the 9-stage APK analysis pipeline."""
    logger.info(f"Pipeline started for job {job_id} ({file_name})")
    try:
        return asyncio.run(run_full_pipeline(apk_path, job_id, file_name, hashes))
    except Exception as e:
        logger.error(f"Pipeline failed for job {job_id}: {e}")
        self.update_state(state="FAILURE", meta={"error": str(e)})
        raise
