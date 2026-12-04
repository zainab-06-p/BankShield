"""Stage 9 entry point used by the pipeline worker.

Generates the PDF threat report and the machine-readable IOC bundles
(JSON + STIX 2.1) for one analysis and returns the Stage 9 output schema.
A missing or misconfigured environment never fails the job — the stage
records a non-``COMPLETED`` status instead.
"""

from __future__ import annotations

import datetime
from pathlib import Path

from loguru import logger

from backend.config import settings
from pipeline.stage9_report.ioc_exporter import IOCExporter
from pipeline.stage9_report.pdf_generator import ThreatReportPDF


def _now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def run_stage9_report(analysis: dict, *, report_dir: str | None = None) -> dict:
    """Generate report artifacts for an analysis bundle.

    Args:
        analysis: Full pipeline analysis bundle (Stage 1–8 outputs).
        report_dir: Directory the artifacts are written to. Defaults to
            ``<work_dir>/<job_id>/reports`` when not supplied.

    Returns the Stage 9 output schema:

        {stage, status, pdf_path, pdf_size_bytes, ioc_json_path,
         ioc_stix_path, ioc_counts, generated_at}
    """
    job_id = analysis.get("job_id", "unknown")
    if report_dir is None:
        report_dir = str(Path(settings.app_work_dir) / job_id / "reports")
    out_dir = Path(report_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    try:
        pdf_path = out_dir / f"bankshield_report_{job_id}.pdf"
        ThreatReportPDF().generate(analysis, str(pdf_path))

        exporter = IOCExporter()
        ioc_data = exporter.collect(analysis)
        ioc_json_path = out_dir / f"iocs_{job_id}.json"
        ioc_stix_path = out_dir / f"iocs_{job_id}.stix.json"
        ioc_json_path.write_text(exporter.export_json(analysis), encoding="utf-8")
        ioc_stix_path.write_text(exporter.export_stix(analysis), encoding="utf-8")

        output = {
            "stage": "REPORT_GENERATION",
            "status": "COMPLETED",
            "pdf_path": str(pdf_path),
            "pdf_size_bytes": pdf_path.stat().st_size,
            "ioc_json_path": str(ioc_json_path),
            "ioc_stix_path": str(ioc_stix_path),
            "ioc_counts": {
                "file_hashes": sum(1 for v in (ioc_data.get("file_hashes") or {}).values() if v),
                "c2_ips": len(ioc_data.get("malicious_ips") or []),
                "c2_domains": len(ioc_data.get("malicious_domains") or []),
                "certificates": len(ioc_data.get("malicious_cert_fingerprints") or []),
                "injected_classes": len(ioc_data.get("injected_classes") or []),
                "mitre_techniques": len(ioc_data.get("mitre_techniques") or []),
            },
            "generated_at": _now_iso(),
        }

        logger.success(
            f"Stage 9 (REPORT_GENERATION) wrote {output['pdf_size_bytes']:,}B PDF + "
            f"{output['ioc_counts']} IOCs for job {job_id}"
        )
        return output

    except Exception as e:  # noqa: BLE001 - report generation is best-effort
        logger.warning(f"Stage 9 (REPORT_GENERATION) failed for job {job_id}: {e}")
        return {
            "stage": "REPORT_GENERATION",
            "status": "ERROR",
            "message": str(e),
        }
