"""Stage 8 entry point used by the pipeline worker.

Never fails the analysis job: when Neo4j is unreachable or disabled the
stage records a non-``COMPLETED`` status (``UNAVAILABLE`` / ``DISABLED``)
and the rest of the pipeline proceeds. The ``status`` field tells the
frontend and the PDF report how much graph intelligence is available.
"""

from __future__ import annotations

import datetime

from loguru import logger

from pipeline.stage8_graph.graph_writer import GraphWriter
from pipeline.stage8_graph.neo4j_client import Neo4jClient, Neo4jClientError


def _now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def run_stage8_graph(
    analysis: dict,
    *,
    uri: str | None = None,
    user: str | None = None,
    password: str | None = None,
    enabled: bool = True,
    timeout: float = 10.0,
) -> dict:
    """Write the analysis bundle into the knowledge graph.

    Returns the Stage 8 output schema:

        {stage, status, nodes_created, relationships_created,
         campaign_linkages, total_linked_apks, written_at}
    """
    if not enabled:
        return {
            "stage": "KNOWLEDGE_GRAPH",
            "status": "DISABLED",
            "message": "Knowledge graph disabled via ENABLE_KNOWLEDGE_GRAPH",
        }

    if not uri:
        return {
            "stage": "KNOWLEDGE_GRAPH",
            "status": "UNAVAILABLE",
            "message": "NEO4J_URI not configured",
        }

    client = Neo4jClient(uri, user=user or "neo4j", password=password or "", timeout=timeout)
    try:
        if not client.ping():
            return {
                "stage": "KNOWLEDGE_GRAPH",
                "status": "UNAVAILABLE",
                "message": f"Neo4j unreachable at {uri}",
            }

        client.ensure_constraints()
        writer = GraphWriter(client)
        result = writer.write_analysis(analysis)

        output = {
            "stage": "KNOWLEDGE_GRAPH",
            "status": "COMPLETED",
            **result,
            "written_at": _now_iso(),
        }
        if result["campaign_linkages"]:
            output["message"] = (
                f"Linked to campaign '{result['campaign_linkages'][0]['campaign_name']}' "
                f"({result['total_linked_apks']} linked APK(s))"
            )
        else:
            output["message"] = "No shared infrastructure detected across analyzed samples."

        logger.success(
            f"Stage 8 (KNOWLEDGE_GRAPH) wrote {len(result['nodes_created'])} node types, "
            f"{len(result['relationships_created'])} relationship types, "
            f"{result['total_linked_apks']} campaign linkages for "
            f"{analysis.get('intake', {}).get('sha256', '?')[:12]}..."
        )
        return output

    except Neo4jClientError as e:
        logger.warning(f"Stage 8 (KNOWLEDGE_GRAPH) unavailable: {e}")
        return {
            "stage": "KNOWLEDGE_GRAPH",
            "status": "UNAVAILABLE",
            "message": str(e),
        }
    finally:
        client.close()
