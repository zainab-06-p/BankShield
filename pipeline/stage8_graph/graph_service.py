"""Read-side queries over the knowledge graph for the API and frontend.

All functions return plain JSON-serializable dicts. Visualisation payloads
use a node/link shape that is trivially consumed by D3 force-directed
layouts in the frontend:

    {"nodes": [{"id", "type", "label", "risk_class", ...}],
     "links": [{"source", "target", "type", ...}]}
"""

from __future__ import annotations

from pipeline.stage8_graph.neo4j_client import Neo4jClient, Neo4jClientError

NODE_TYPE_LABEL = {
    "APK": "APK",
    "Certificate": "Certificate",
    "C2Server": "C2 Server",
    "Bank": "Bank",
    "Campaign": "Campaign",
}

_RISK_ORDER = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}


# ─────────────────────────────────────────────────────────────────────────────
# Graph overview / statistics
# ─────────────────────────────────────────────────────────────────────────────
def get_overview(client: Neo4jClient) -> dict:
    """Aggregate statistics shown on the dashboard's threat overview panel."""
    node_counts = client.run(
        """
        MATCH (n)
        RETURN labels(n) AS labels, count(n) AS count
        ORDER BY count DESC
        """
    )
    risk_distribution = client.run(
        """
        MATCH (a:APK)
        RETURN coalesce(a.risk_class, 'UNKNOWN') AS risk_class, count(a) AS count
        ORDER BY count DESC
        """
    )
    total_apks = client.run("MATCH (a:APK) RETURN count(a) AS count")[0]["count"]
    total_campaigns = client.run("MATCH (g:Campaign) RETURN count(g) AS count")[0]["count"]
    critical_apks = client.run(
        "MATCH (a:APK) WHERE a.risk_class = 'CRITICAL' RETURN count(a) AS count"
    )[0]["count"]

    recent = client.run(
        """
        MATCH (a:APK)
        RETURN a.sha256 AS sha256, a.package_name AS package_name,
               a.risk_class AS risk_class, a.file_name AS file_name,
               a.analysis_date AS analysis_date
        ORDER BY a.analysis_date DESC LIMIT 12
        """
    )

    return {
        "total_nodes": sum(c["count"] for c in node_counts),
        "node_counts": [
            {"type": next(iter(labels), "unknown"), "count": count}
            for row in node_counts
            for labels in [row["labels"]]
            for count in [row["count"]]
        ],
        "total_apks": total_apks,
        "critical_apks": critical_apks,
        "total_campaigns": total_campaigns,
        "risk_distribution": [
            {"risk_class": r["risk_class"], "count": r["count"]} for r in risk_distribution
        ],
        "recent_apks": recent,
    }


# ─────────────────────────────────────────────────────────────────────────────
# APK subgraph (used by the result page's graph panel)
# ─────────────────────────────────────────────────────────────────────────────
def get_apk_subgraph(client: Neo4jClient, sha256: str) -> dict:
    """Return a depth-limited neighbourhood of one APK for visualization.

    Includes the APK's certificate, C2 servers, cloned bank, and campaign
    (plus the other APKs sharing that infrastructure, one hop away).
    """
    rows = client.run(
        """
        MATCH (a:APK {sha256: $sha256})
        OPTIONAL MATCH (a)-[r1:SIGNED_WITH]->(c:Certificate)
        OPTIONAL MATCH (a)-[r2:CONNECTS_TO]->(s:C2Server)
        OPTIONAL MATCH (a)-[r3:CLONES]->(b:Bank)
        OPTIONAL MATCH (a)-[r4:PART_OF]->(g:Campaign)
        OPTIONAL MATCH (g)<-[r5:PART_OF]-(peer:APK)
        RETURN a, c, s, b, g, peer,
               type(r1) AS r1t, type(r2) AS r2t, type(r3) AS r3t,
               type(r4) AS r4t, type(r5) AS r5t
        """,
        sha256=sha256,
    )

    nodes: dict[str, dict] = {}
    links: list[dict] = []

    def _add_node(key: str, ntype: str, props: dict) -> None:
        if key and key not in nodes:
            nodes[key] = {
                "id": key,
                "type": ntype,
                "label": NODE_TYPE_LABEL.get(ntype, ntype),
            }
            nodes[key].update(_clean_props(props))

    def _add_link(source: str, target: str, rtype: str) -> None:
        if source and target and rtype:
            links.append({"source": source, "target": target, "type": rtype})

    apk_props = None
    for row in rows:
        apk_props = row.get("a")
        apk_key = apk_props.get("sha256") if apk_props else sha256
        _add_node(apk_key, "APK", apk_props or {})

        cert = row.get("c")
        c2 = row.get("s")
        bank = row.get("b")
        campaign = row.get("g")
        peer = row.get("peer")
        campaign_key = None

        if cert:
            ck = cert.get("fingerprint")
            _add_node(ck, "Certificate", cert)
            _add_link(apk_key, ck, row.get("r1t"))
        if c2:
            sk = c2.get("address")
            _add_node(sk, "C2Server", c2)
            _add_link(apk_key, sk, row.get("r2t"))
        if bank:
            bk = bank.get("package_name")
            _add_node(bk, "Bank", bank)
            _add_link(apk_key, bk, row.get("r3t"))
        if campaign:
            campaign_key = campaign.get("name")
            _add_node(campaign_key, "Campaign", campaign)
            _add_link(apk_key, campaign_key, row.get("r4t"))
        if peer and peer.get("sha256") != sha256:
            pk = peer.get("sha256")
            _add_node(pk, "APK", peer)
            if campaign_key:
                _add_link(campaign_key, pk, row.get("r5t"))

    if not nodes:
        raise Neo4jClientError(f"No APK node found for sha256 {sha256}")

    return {
        "root": sha256,
        "nodes": list(nodes.values()),
        "links": links,
    }


# ─────────────────────────────────────────────────────────────────────────────
# Campaigns
# ─────────────────────────────────────────────────────────────────────────────
def list_campaigns(client: Neo4jClient) -> list[dict]:
    """Return every campaign with its linked-APK summary, newest first."""
    rows = client.run(
        """
        MATCH (g:Campaign)<-[:PART_OF]-(a:APK)
        WITH g, count(a) AS apk_count,
             avg(a.tamper_score) AS avg_tamper,
             collect(DISTINCT a.risk_class) AS risk_classes
        RETURN g.name AS name, g.created AS created, g.updated AS updated,
               apk_count, avg_tamper, risk_classes
        ORDER BY g.updated DESC
        """
    )
    return [_campaign_row(r) for r in rows]


def get_campaign(client: Neo4jClient, name: str) -> dict:
    """Full subgraph for a campaign (its APKs + shared infrastructure)."""
    rows = client.run(
        """
        MATCH (g:Campaign {name: $name})<-[:PART_OF]-(a:APK)
        OPTIONAL MATCH (a)-[:SIGNED_WITH]->(c:Certificate)
        OPTIONAL MATCH (a)-[:CONNECTS_TO]->(s:C2Server)
        OPTIONAL MATCH (a)-[:CLONES]->(b:Bank)
        RETURN g, a, c, s, b
        """,
        name=name,
    )
    nodes: dict[str, dict] = {}
    links: list[dict] = []

    def _add(key: str, ntype: str, props: dict) -> None:
        if key and key not in nodes:
            nodes[key] = {"id": key, "type": ntype, "label": NODE_TYPE_LABEL.get(ntype, ntype)}
            nodes[key].update(_clean_props(props))

    def _link(src: str, dst: str, rtype: str) -> None:
        if src and dst:
            links.append({"source": src, "target": dst, "type": rtype})

    for row in rows:
        g = row.get("g") or {}
        gk = g.get("name")
        _add(gk, "Campaign", g)
        a = row.get("a") or {}
        ak = a.get("sha256")
        _add(ak, "APK", a)
        _link(gk, ak, "PART_OF")
        if row.get("c"):
            ck = row["c"].get("fingerprint")
            _add(ck, "Certificate", row["c"])
            _link(ak, ck, "SIGNED_WITH")
        if row.get("s"):
            sk = row["s"].get("address")
            _add(sk, "C2Server", row["s"])
            _link(ak, sk, "CONNECTS_TO")
        if row.get("b"):
            bk = row["b"].get("package_name")
            _add(bk, "Bank", row["b"])
            _link(ak, bk, "CLONES")

    if not nodes:
        raise Neo4jClientError(f"Campaign '{name}' not found")

    return {"name": name, "nodes": list(nodes.values()), "links": links}


# ─────────────────────────────────────────────────────────────────────────────
# Search
# ─────────────────────────────────────────────────────────────────────────────
def search_graph(client: Neo4jClient, query: str, limit: int = 25) -> list[dict]:
    """Fuzzy search across APK package/file names, certificates and C2 hosts."""
    q = f"(?i).*{query.strip()}.*"
    rows = client.run(
        """
        MATCH (a:APK)
        WHERE a.package_name =~ $q OR a.file_name =~ $q
           OR a.sha256 =~ $q OR a.md5 =~ $q
        RETURN a.sha256 AS sha256, a.package_name AS package_name,
               a.file_name AS file_name, a.risk_class AS risk_class,
               a.tamper_score AS tamper_score, a.analysis_date AS analysis_date
        ORDER BY a.analysis_date DESC LIMIT $limit
        """,
        q=q,
        limit=int(limit),
    )
    return rows


# ─────────────────────────────────────────────────────────────────────────────
# Helpers
# ─────────────────────────────────────────────────────────────────────────────
def _campaign_row(row: dict) -> dict:
    risk_classes = row.get("risk_classes") or []
    risk_classes = [r for r in risk_classes if r and r != "UNKNOWN"]
    top_risk = max(risk_classes, key=lambda r: _RISK_ORDER.get(r, 0)) if risk_classes else "UNKNOWN"
    return {
        "name": row.get("name"),
        "created": row.get("created"),
        "updated": row.get("updated"),
        "apk_count": row.get("apk_count", 0),
        "avg_tamper_score": round(float(row.get("avg_tamper") or 0), 2),
        "top_risk_class": top_risk,
    }


def _clean_props(props: dict) -> dict:
    """Drop heavy/unserializable properties that are not useful on a graph node."""
    skip = {"narrative_summary", "mitre_labels"}
    out = {}
    for k, v in (props or {}).items():
        if k in skip or k.startswith("_"):
            continue
        if isinstance(v, (list, dict)) and len(v) > 20:
            continue
        out[k] = v
    return out
