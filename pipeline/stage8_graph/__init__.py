"""Stage 8 — Knowledge Graph (Neo4j).

Links every analyzed APK to its signing certificate, command-and-control
servers, the PSB bank it clones, and any fraud campaign it belongs to. The
result is a queryable threat-intelligence graph that surfaces shared
infrastructure across otherwise-unrelated samples.

Modules:
  * ``neo4j_client`` — driver management, constraints, connectivity checks.
  * ``graph_writer``  — writes analysis results into the graph.
  * ``graph_service`` — read-side queries consumed by the API/frontend.
"""
