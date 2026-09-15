from contextlib import asynccontextmanager

from loguru import logger
from motor.motor_asyncio import AsyncIOMotorClient
from pymongo import MongoClient

from backend.config import settings


class MongoDatabase:
    """Singleton wrapper around MongoDB providing async (Motor) and sync (PyMongo) clients.

    FastAPI endpoints use the async client; Celery worker tasks use the sync
    client (workers are synchronous by default). Both point at the same database.
    """

    _async_client: AsyncIOMotorClient | None = None
    _sync_client: MongoClient | None = None

    @property
    def async_client(self) -> AsyncIOMotorClient:
        if self._async_client is None:
            self._async_client = AsyncIOMotorClient(settings.mongodb_url)
            logger.info(f"Async MongoDB client created -> {settings.mongodb_url}")
        return self._async_client

    @property
    def sync_client(self) -> MongoClient:
        if self._sync_client is None:
            self._sync_client = MongoClient(settings.mongodb_url)
            logger.info(f"Sync MongoDB client created -> {settings.mongodb_url}")
        return self._sync_client

    @property
    def db(self):
        return self.async_client[settings.mongodb_db]

    @property
    def sync_db(self):
        return self.sync_client[settings.mongodb_db]

    async def close(self) -> None:
        if self._async_client is not None:
            self._async_client.close()
            self._async_client = None
        if self._sync_client is not None:
            self._sync_client.close()
            self._sync_client = None

    async def ping(self) -> bool:
        try:
            await self.async_client.admin.command("ping")
            return True
        except Exception:
            return False


mongo = MongoDatabase()


async def init_db() -> None:
    """Create collections and indexes on startup (idempotent)."""
    db = mongo.db

    # Jobs collection: one document per analysis job.
    await db.jobs.create_index("job_id", unique=True)
    await db.jobs.create_index("created_at")

    # Analysis results collection: dedup key is APK SHA-256.
    await db.analysis_results.create_index("sha256", unique=True)
    await db.analysis_results.create_index("file_name")
    await db.analysis_results.create_index("queued_at")

    # VirusTotal lookup cache (Stage 4) — one row per SHA-256.
    await db.vt_lookups.create_index("sha256", unique=True)

    # Feedback collection (used by later stages / analyst feedback).
    await db.feedback.create_index("apk_sha256")
    await db.feedback.create_index("job_id")

    logger.info("MongoDB collections and indexes ensured")


@asynccontextmanager
async def get_db():
    """Async context manager yielding the Motor database (async endpoints)."""
    yield mongo.db


def get_sync_db():
    """Return the sync PyMongo database (Celery worker tasks)."""
    return mongo.sync_db
