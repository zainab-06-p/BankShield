"""Write analysis results into the Neo4j knowledge graph.

Every completed analysis produces at least an ``APK`` node and its
``SIGNED_WITH`` certificate edge. When the twin engine found a PSB clone,
the APK is additionally linked to the matching ``Bank``; when C2 servers or
injected endpoints were confirmed they become ``C2Server`` nodes linked via
``CONNECTS_TO``. Finally the writer checks whether the sample shares a
signing certificate or C2 infrastructure with previously-seen APKs and, if
so, attaches all of them to a shared ``Campaign``.

Graph schema (Node:APK)-[:SIGNED_WITH]->(Certificate),
(APK)-[:CONNECTS_TO]->(C2Server), (APK)-[:CLONES]->(Bank),
(APK)-[:PART_OF]->(Campaign), (Certificate/C2Server)-[:USED_IN]->(Campaign).
"""

from __future__ import annotations

import datetime
import re

from loguru import logger

from pipeline.stage8_graph.neo4j_client import Neo4jClient, Neo4jClientError

CAMPAIGN_MONTH = datetime.datetime.now(datetime.timezone.utc).strftime("%b%Y")


def _first_line(text: str, limit: int = 240) -> str:
    """First non-empty line of a narrative, truncated, for graph display."""
    for line in (text or "").splitlines():
        if line.strip():
            return line.strip()[:limit]
    return ""


def _sanitize_name(name: str) -> str:
    """Turn a bank/app label into a safe, human-readable campaign token."""
    return re.sub(r"[^A-Za-z0-9]+", "", name)[:24] or "Unknown"


class GraphWriter:
    """Orchestrates the node/relationship writes for one analysis."""

    def __init__(self, client: Neo4jClient):
        self.client = client

    # ── top-level entry point ────────────────────────────────────────────
    def write_analysis(self, analysis: dict) -> dict:
        """Persist one analysis bundle into the graph.

        Returns a summary dict consumed by the pipeline's Stage 8 output:
        ``nodes_created``, ``relationships_created``, ``campaign_linkages``
        and ``total_linked_apks``.
        """
        intake = analysis.get("intake") or {}
        sha256 = intake.get("sha256")
        if not sha256:
            raise Neo4jClientError("analysis bundle has no intake.sha256 — cannot write to graph")

        nodes: list[str] = []
        rels: list[str] = []

        nodes.append("APK")
        self._write_apk_node(analysis)

        cert_fp = self._write_certificate_relationship(analysis)
        if cert_fp:
            nodes.append("Certificate")
            rels.append("SIGNED_WITH")

        c2_count = self._write_c2_relationships(analysis)
        if c2_count:
            nodes.append("C2Server")
            rels.append("CONNECTS_TO")

        bank_cloned = self._write_bank_cloning_relationship(analysis)
        if bank_cloned:
            nodes.append("Bank")
            rels.append("CLONES")

        linkages = self._link_campaign(analysis)

        if linkages:
            rels.append("PART_OF")
            nodes.append("Campaign")

        return {
            "nodes_created": sorted(set(nodes)),
            "relationships_created": sorted(set(rels)),
            "campaign_linkages": linkages,
            "total_linked_apks": len(linkages),
        }

    # ── individual writes ────────────────────────────────────────────────
    def _write_apk_node(self, analysis: dict) -> None:
        intake = analysis.get("intake") or {}
        static = analysis.get("static") or {}
        manifest = static.get("manifest") or {}
        ml = analysis.get("ml") or {}
        twin = analysis.get("twin") or {}
        genai = analysis.get("genai") or {}
        vt = analysis.get("vt") or {}

        techniques = [t.get("id") for t in (genai.get("mitre_techniques") or [])]
        technique_names = [
            f"{t.get('id')} {t.get('name')}"
            for t in (genai.get("mitre_techniques") or [])
        ]

        self.client.run(
            """
            MERGE (a:APK {sha256: $sha256})
            SET a.md5 = $md5,
                a.sha1 = $sha1,
                a.file_name = $file_name,
                a.file_size_bytes = $file_size_bytes,
                a.dex_count = $dex_count,
                a.package_name = $package_name,
                a.risk_class = $risk_class,
                a.confidence = $confidence,
                a.tamper_score = $tamper_score,
                a.mitre_techniques = $mitre_techniques,
                a.mitre_labels = $mitre_labels,
                a.c2_confirmed = $c2_confirmed,
                a.vt_malicious_count = $vt_malicious_count,
                a.vt_total_engines = $vt_total_engines,
                a.narrative_summary = $narrative_summary,
                a.analysis_date = datetime()
            """,
            sha256=intake.get("sha256"),
            md5=intake.get("md5", ""),
            sha1=intake.get("sha1", ""),
            file_name=intake.get("file_name", ""),
            file_size_bytes=intake.get("file_size_bytes", 0),
            dex_count=intake.get("dex_count", 0),
            package_name=manifest.get("package_name", ""),
            risk_class=ml.get("risk_class", twin.get("risk_classification", "UNKNOWN")),
            confidence=ml.get("confidence", 0.0),
            tamper_score=twin.get("tamper_risk_score", 0.0),
            mitre_techniques=techniques,
            mitre_labels=technique_names,
            c2_confirmed=bool(twin.get("c2_confirmed", False)),
            vt_malicious_count=vt.get("malicious_count", 0),
            vt_total_engines=vt.get("total_engines", 0),
            narrative_summary=_first_line(genai.get("narrative", "")),
        )

    def _write_certificate_relationship(self, analysis: dict) -> str | None:
        static = analysis.get("static") or {}
        cert = static.get("certificate") or {}
        cert_fp = cert.get("sha256_fingerprint") or cert.get("fingerprint")
        if not cert_fp:
            return None

        self.client.run(
            """
            MERGE (c:Certificate {fingerprint: $fp})
            SET c.issuer = $issuer,
                c.subject = $subject,
                c.is_self_signed = $is_self_signed,
                c.is_debug_cert = $is_debug_cert,
                c.validity_days = $validity_days,
                c.days_since_issued = $days_since_issued,
                c.first_seen = datetime()
            WITH c
            MATCH (a:APK {sha256: $sha256})
            MERGE (a)-[:SIGNED_WITH]->(c)
            """,
            fp=cert_fp,
            issuer=cert.get("issuer", "Unknown"),
            subject=cert.get("subject", ""),
            is_self_signed=bool(cert.get("is_self_signed", False)),
            is_debug_cert=bool(cert.get("is_debug_cert", False)),
            validity_days=cert.get("validity_days", 0),
            days_since_issued=cert.get("days_since_issued", 0),
            sha256=(analysis.get("intake") or {}).get("sha256"),
        )
        return cert_fp

    def _write_c2_relationships(self, analysis: dict) -> int:
        twin = analysis.get("twin") or {}
        c2_servers = twin.get("c2_servers") or []
        if not c2_servers:
            return 0

        sha256 = (analysis.get("intake") or {}).get("sha256")
        for address in c2_servers:
            kind = _classify_address(address)
            self.client.run(
                """
                MERGE (s:C2Server {address: $address})
                SET s.kind = $kind, s.first_seen = datetime()
                WITH s
                MATCH (a:APK {sha256: $sha256})
                MERGE (a)-[:CONNECTS_TO]->(s)
                """,
                address=str(address),
                kind=kind,
                sha256=sha256,
            )
        return len(c2_servers)

    def _write_bank_cloning_relationship(self, analysis: dict) -> bool:
        twin = analysis.get("twin") or {}
        if twin.get("status") != "MATCHED":
            return False

        matched = twin.get("matched_real_app", "")
        package_name = _extract_package(matched)
        if not package_name:
            return False

        self.client.run(
            """
            MERGE (b:Bank {package_name: $pkg})
            SET b.app_name = $app_name,
                b.tamper_score = $tamper_score,
                b.risk_class = $risk_class
            WITH b
            MATCH (a:APK {sha256: $sha256})
            MERGE (a)-[:CLONES {similarity_score: $similarity, injected_classes: $injected}]->(b)
            """,
            pkg=package_name,
            app_name=matched.split(" (")[0],
            tamper_score=twin.get("tamper_risk_score", 0.0),
            risk_class=twin.get("risk_classification", "LOW"),
            sha256=(analysis.get("intake") or {}).get("sha256"),
            similarity=twin.get("twin_similarity_score", 0.0),
            injected=twin.get("injected_classes") or [],
        )
        return True

    # ── campaign linkage ─────────────────────────────────────────────────
    def _link_campaign(self, analysis: dict) -> list[dict]:
        """Attach the APK to a shared campaign when its cert/C2 overlaps with
        previously analyzed APKs; otherwise return an empty list."""
        sha256 = (analysis.get("intake") or {}).get("sha256")

        shared = self.client.run(
            """
            MATCH (a:APK {sha256: $sha256})
            OPTIONAL MATCH (a)-[:SIGNED_WITH]->(c:Certificate)<-[:SIGNED_WITH]-(other:APK)
            WHERE other.sha256 <> $sha256
            WITH a, collect(DISTINCT {sha256: other.sha256, link: 'shared_certificate'}) AS cert_links
            OPTIONAL MATCH (a)-[:CONNECTS_TO]->(s:C2Server)<-[:CONNECTS_TO]-(o2:APK)
            WHERE o2.sha256 <> $sha256
            WITH cert_links, collect(DISTINCT {sha256: o2.sha256, link: 'shared_c2'}) AS c2_links
            UNWIND (cert_links + c2_links) AS link
            WITH link WHERE link.sha256 IS NOT NULL
            RETURN DISTINCT link.sha256 AS sha256, link.link AS link_type
            """,
            sha256=sha256,
        )

        if not shared:
            return []

        campaign_name = self._campaign_name(analysis)
        self.client.run(
            """
            MERGE (g:Campaign {name: $name})
            SET g.created = coalesce(g.created, datetime()),
                g.updated = datetime()
            WITH g
            MATCH (a:APK {sha256: $sha256})
            MERGE (a)-[:PART_OF]->(g)
            """,
            name=campaign_name,
            sha256=sha256,
        )

        linkages = []
        for row in shared:
            other_sha = row.get("sha256")
            if not other_sha:
                continue
            linkages.append(
                {
                    "sha256": other_sha,
                    "link_type": row.get("link_type", "shared_certificate"),
                    "campaign_name": campaign_name,
                }
            )
            self.client.run(
                """
                MATCH (g:Campaign {name: $name})
                MATCH (o:APK {sha256: $sha256})
                MERGE (o)-[:PART_OF]->(g)
                """,
                name=campaign_name,
                sha256=other_sha,
            )
            self._link_campaign_infrastructure(campaign_name, other_sha, row.get("link_type"))

        return linkages

    def _link_campaign_infrastructure(self, campaign_name: str, apk_sha256: str, link_type: str) -> None:
        """Link the certificate / C2 server to the campaign so shared
        infrastructure is visible from the campaign node."""
        if link_type == "shared_certificate":
            self.client.run(
                """
                MATCH (g:Campaign {name: $name})
                MATCH (o:APK {sha256: $sha256})-[:SIGNED_WITH]->(c:Certificate)
                MERGE (c)-[:USED_IN]->(g)
                """,
                name=campaign_name,
                sha256=apk_sha256,
            )
        else:
            self.client.run(
                """
                MATCH (g:Campaign {name: $name})
                MATCH (o:APK {sha256: $sha256})-[:CONNECTS_TO]->(s:C2Server)
                MERGE (s)-[:USED_IN]->(g)
                """,
                name=campaign_name,
                sha256=apk_sha256,
            )

    def _campaign_name(self, analysis: dict) -> str:
        twin = analysis.get("twin") or {}
        bank = _sanitize_name(twin.get("matched_real_app", "").split(" (")[0])
        prefix = bank or _sanitize_name((analysis.get("static") or {}).get("manifest", {}).get("package_name", ""))
        return f"{prefix}_Clone_{CAMPAIGN_MONTH}" if prefix else f"Unknown_Clone_{CAMPAIGN_MONTH}"


def _extract_package(matched_real_app: str) -> str | None:
    """Pull ``com.example.pkg`` out of ``App Name (com.example.pkg)``."""
    if " (" in matched_real_app and matched_real_app.endswith(")"):
        return matched_real_app.split(" (", 1)[1][:-1]
    return None


def _classify_address(address: str) -> str:
    """C2 endpoints are either IPv4 addresses or domains."""
    import ipaddress

    try:
        ipaddress.ip_address(address)
        return "ipv4"
    except ValueError:
        return "domain"
