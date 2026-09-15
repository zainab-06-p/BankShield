import redis.asyncio as aioredis
from loguru import logger

from backend.config import settings

_redis: aioredis.Redis | None = None


def _parse_redis_url(url: str):
    """Parse redis://host:port/db into components."""
    from urllib.parse import urlparse
    p = urlparse(url)
    return p.hostname or "localhost", p.port or 6379, int((p.path or "/0").lstrip("/") or 0)


def get_redis() -> aioredis.Redis:
    """Return a lazily-initialized async Redis client."""
    global _redis
    if _redis is None:
        host, port, db = _parse_redis_url(settings.redis_url)
        _redis = aioredis.Redis(
            host=host,
            port=port,
            db=db,
            decode_responses=True,
            socket_connect_timeout=5,
            socket_timeout=5,
        )
        logger.info(f"Async Redis client created -> {host}:{port}/{db}")
    return _redis


async def init_redis() -> None:
    """Verify Redis connectivity at startup (non-fatal)."""
    client = get_redis()
    try:
        pong = await client.ping()
        logger.info(f"Redis connectivity OK: {pong}")
    except Exception as e:
        logger.warning(f"Redis unavailable at startup: {e}")
