import sys
from pathlib import Path

from celery import Celery

from backend.config import settings

celery_app = Celery(
    "bankshield",
    broker=settings.celery_broker_url,
    backend=settings.celery_result_backend,
)

celery_app.conf.update(
    task_default_queue="analysis",
    task_track_started=True,
    task_acks_late=True,
    worker_prefetch_multiplier=1,
    result_expires=86400,
    broker_connection_retry_on_startup=True,
)

celery_app.autodiscover_tasks(["backend.worker"])
