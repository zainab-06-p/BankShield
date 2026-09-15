from fastapi import APIRouter

from backend.database import mongo
from backend.redis_client import get_redis

router = APIRouter()


@router.get("/health")
async def health():
    """Liveness probe reporting connectivity of MongoDB and Redis."""
    mongo_ok = await mongo.ping()
    try:
        redis_ok = bool(await get_redis().ping())
    except Exception:
        redis_ok = False

    return {
        "status": "OK" if (mongo_ok and redis_ok) else "DEGRADED",
        "mongo": "OK" if mongo_ok else "DOWN",
        "redis": "OK" if redis_ok else "DOWN",
    }
