"""Export Indicators of Compromise in machine-readable formats.

Two formats are produced for every report:

  * ``export_json`` — a compact, flat bundle ideal for SIEM ingestion.
  * ``export_stix`` — a STIX 2.1 ``bundle`` with ``indicator`` and
    ``malware`` objects, suitable for sharing with external threat-intel
    platforms and CERT-In.
"""

from __future__ import annotations

import datetime
import json
import uuid


def _now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat() + "Z"


class IOCExporter:
    """Build IOC bundles from a Stage 9 analysis bundle."""

    def collect(self, analysis: dict) -> dict:
        """Extract the raw indicators from an analysis bundle.

        Returns a normalized structure shared by both exporters.
        """
        intake = analysis.get("intake") or {}
        static = analysis.get("static") or {}
        manifest = static.get("manifest") or {}
        certificate = static.get("certificate") or {}
        twin = analysis.get("twin") or {}
        genai = analysis.get("genai") or {}
        ml = analysis.get("ml") or {}
        vt = analysis.get("vt") or {}

        l5 = (twin.get("levels") or {}).get("L5") or {}
        injected_endpoints = l5.get("injected_endpoints") or []

        return {
            "report_id": analysis.get("job_id", "N/A"),
            "generated_at": _now_iso(),
            "risk_score": ml.get("risk_class"),
            "tamper_score": twin.get("tamper_risk_score", 0.0) if twin.get("reference_available") is not False else None,
            "tamper_measured": twin.get("reference_available") is not False,
            "file_name": intake.get("file_name", ""),
            "file_hashes": {
                "md5": intake.get("md5", ""),
                "sha1": intake.get("sha1", ""),
                "sha256": intake.get("sha256", ""),
            },
            "package_name": manifest.get("package_name", ""),
            "malicious_ips": [e for e in twin.get("c2_servers", []) if _is_ip(e)],
            "malicious_domains": sorted(
                {
                    e.get("url", "")
                    for e in injected_endpoints
                    if e.get("type") == "DOMAIN" and e.get("url")
                }
            ),
            "malicious_cert_fingerprints": [
                fp for fp in [certificate.get("sha256_fingerprint")] if fp
            ],
            "malicious_package_names": [p for p in [manifest.get("package_name")] if p],
            "injected_classes": twin.get("injected_classes", []),
            "mitre_techniques": [t.get("id") for t in genai.get("mitre_techniques", [])],
            "virustotal": {
                "malicious_count": vt.get("malicious_count", 0),
                "total_engines": vt.get("total_engines", 0),
                "threat_label": vt.get("threat_label"),
            } if vt.get("status") in ("COMPLETED", "CACHE_HIT") else None,
        }

    def export_json(self, analysis: dict) -> str:
        """Simple JSON IOC bundle for SIEM ingestion."""
        return json.dumps(self.collect(analysis), indent=2)

    def export_stix(self, analysis: dict) -> str:
        """STIX 2.1 bundle: malware object + file/network indicators."""
        data = self.collect(analysis)
        now = data["generated_at"]

        objects = [
            {
                "type": "malware",
                "spec_version": "2.1",
                "id": f"malware--{uuid.uuid4()}",
                "created": now,
                "modified": now,
                "name": f"BankingTrojan_{data['package_name'] or data['file_hashes']['sha256'][:8]}",
                "malware_types": ["banking-trojan", "spyware"],
                "is_family": False,
                "description": (
                    "Android banking trojan / fake PSB banking app identified by "
                    "BankShield. See IOCs for hashes, network endpoints and MITRE techniques."
                ),
            }
        ]

        sha256 = data["file_hashes"]["sha256"]
        if sha256:
            objects.append(
                {
                    "type": "indicator",
                    "spec_version": "2.1",
                    "id": f"indicator--{uuid.uuid4()}",
                    "created": now,
                    "modified": now,
                    "name": f"Malicious APK: {data['file_name'] or sha256[:16]}",
                    "indicator_types": ["malicious-activity"],
                    "pattern": f"[file:hashes.'SHA-256' = '{sha256}']",
                    "pattern_type": "stix",
                    "valid_from": now,
                    "kill_chain_phases": [
                        {"kill_chain_name": "mitre-attack-mobile", "phase_name": "initial-access"}
                    ],
                }
            )

        for address in data["malicious_ips"]:
            objects.append(self._network_indicator(address, "ipv4-addr", now))
        for domain in data["malicious_domains"]:
            objects.append(self._network_indicator(domain, "domain-name", now))
        for fp in data["malicious_cert_fingerprints"]:
            objects.append(self._cert_indicator(fp, now))

        bundle = {
            "type": "bundle",
            "id": f"bundle--{uuid.uuid4()}",
            "spec_version": "2.1",
            "objects": objects,
        }
        return json.dumps(bundle, indent=2)

    def _network_indicator(self, value: str, stix_type: str, now: str) -> dict:
        return {
            "type": "indicator",
            "spec_version": "2.1",
            "id": f"indicator--{uuid.uuid4()}",
            "created": now,
            "modified": now,
            "name": f"C2 {stix_type}: {value}",
            "indicator_types": ["malicious-activity"],
            "pattern": (
                f"[network-traffic:dst_ref.type = '{stix_type}' AND "
                f"network-traffic:dst_ref.value = '{value}']"
            ),
            "pattern_type": "stix",
            "valid_from": now,
        }

    def _cert_indicator(self, fingerprint: str, now: str) -> dict:
        return {
            "type": "indicator",
            "spec_version": "2.1",
            "id": f"indicator--{uuid.uuid4()}",
            "created": now,
            "modified": now,
            "name": f"Malicious signing certificate: {fingerprint[:16]}...",
            "indicator_types": ["malicious-activity"],
            "pattern": (
                f"[x509-certificate:hashes.'SHA-256' = '{fingerprint}']"
            ),
            "pattern_type": "stix",
            "valid_from": now,
        }


def _is_ip(value: str) -> bool:
    try:
        import ipaddress

        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False
