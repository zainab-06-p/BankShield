"""Knowledge-graph API — feeds the frontend's graph explorer and dashboard.

All queries are performed synchronously against Neo4j via
``pipeline.stage8_graph`` (the driver is short-lived per request), then
returned as JSON. When the graph is disabled/unreachable the endpoints
return ``503`` with a clear message instead of crashing.
"""

from fastapi import APIRouter, HTTPException, Query
from starlette.concurrency import run_in_threadpool
from loguru import logger

from backend.config import settings
from pipeline.stage8_graph import graph_service
from pipeline.stage8_graph.neo4j_client import Neo4jClient, Neo4jClientError

router = APIRouter()


def _client() -> Neo4jClient:
    return Neo4jClient(
        settings.neo4j_uri,
        user=settings.neo4j_user,
        password=settings.neo4j_password,
        timeout=settings.neo4j_timeout_seconds,
    )


def _guard() -> Neo4jClient:
    """Create and health-check a client, raising 503 when unavailable."""
    client = _client()
    if not settings.enable_knowledge_graph:
        client.close()
        raise HTTPException(status_code=503, detail="Knowledge graph disabled")
    if not client.ping():
        client.close()
        raise HTTPException(status_code=503, detail=f"Neo4j unreachable at {settings.neo4j_uri}")
    return client


async def _run(fn, *args) -> dict:
    """Run a sync graph query without blocking the event loop."""
    client = _guard()
    try:
        result = await run_in_threadpool(fn, client, *args)
        return result
    except Neo4jClientError as e:
        logger.warning(f"Graph query failed: {e}")
        raise HTTPException(status_code=503, detail=str(e))
    finally:
        client.close()


@router.get("/graph/overview")
async def graph_overview():
    """Aggregate statistics for the dashboard threat-overview panel."""
    return await _run(graph_service.get_overview)


@router.get("/graph/apk/{sha256}")
async def graph_apk(sha256: str):
    """Depth-limited subgraph around one APK (cert, C2, bank, campaign)."""
    result = await _run(graph_service.get_apk_subgraph, sha256)
    return {"sha256": sha256, **result}


@router.get("/graph/campaigns")
async def graph_campaigns():
    """List all fraud campaigns with their linked-APK summary."""
    result = await _run(graph_service.list_campaigns)
    return {"campaigns": result}


@router.get("/graph/campaign/{name}")
async def graph_campaign(name: str):
    """Full subgraph of one campaign (APKs + shared infrastructure)."""
    return await _run(graph_service.get_campaign, name)


@router.get("/graph/search")
async def graph_search(q: str = Query(..., min_length=2), limit: int = Query(25, le=100)):
    """Search graph nodes by package/file name, hash or host."""
    result = await _run(graph_service.search_graph, q, limit)
    return {"query": q, "results": result}