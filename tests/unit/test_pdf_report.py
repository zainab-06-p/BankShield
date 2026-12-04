from pipeline.stage9_report.pdf_generator import ThreatReportPDF


def _analysis():
    """A bundle whose mined text would break ReportLab's paragraph parser."""
    return {
        "job_id": "job-test",
        "intake": {"file_name": "sample.apk", "sha256": "a" * 64,
                   "file_size_bytes": 4096, "dex_count": 1},
        "static": {
            "manifest": {"package_name": "com.example.<para"},
            "permissions": {"CRITICAL": [], "HIGH": [], "MEDIUM": [],
                            "risk_summary": {"overall_risk": "LOW"}},
            "certificate": {"issuer": "CN=<unclosed", "is_self_signed": True},
            "strings": {"findings": {"suspicious_commands": ["su -c '<para" + "x" * 2000]}},
        },
        "twin": {"status": "NO_MATCH", "message": "no <match"},
        "vt": {"status": "NOT_FOUND", "message": "<unknown"},
        "ml": {"risk_class": "LOW", "method": "rule_based", "score": 8.0},
        "genai": {"narrative": "EXECUTIVE SUMMARY\nRisk <LOW>\n\nsecond <para block"},
        "graph": {"status": "DISABLED", "message": "<neo4j down"},
        "reports": {},
    }


def test_pdf_escapes_mined_text_and_bounds_cell_height(tmp_path):
    out = tmp_path / "report.pdf"
    ThreatReportPDF().generate(_analysis(), str(out))
    assert out.exists()
    assert out.stat().st_size > 1000
