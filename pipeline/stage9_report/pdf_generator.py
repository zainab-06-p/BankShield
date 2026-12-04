"""Professional CERT-In-ready PDF threat report generator.

Built on ReportLab. The report is structured for a bank security officer
who may not be technical: every section cites the specific evidence
(permissions, injected classes, C2 hosts, IOCs, MITRE techniques) collected
by the pipeline, and the whole document carries BankShield's navy/red
visual language with a CONFIDENTIAL classification banner.

The generator is intentionally defensive — it never raises on a partially
missing analysis bundle, so a report is always produced.
"""

from __future__ import annotations

import datetime
from pathlib import Path

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import cm
from reportlab.lib.enums import TA_LEFT, TA_CENTER
from reportlab.platypus import (
    HRFlowable,
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

# ── BankShield palette ───────────────────────────────────────────────────────
PRIMARY = colors.HexColor("#1E3A8A")      # deep navy
PRIMARY_DARK = colors.HexColor("#172554")
ACCENT = colors.HexColor("#2563EB")
BG = colors.HexColor("#F8FAFC")
BORDER = colors.HexColor("#E2E8F0")
MUTED = colors.HexColor("#64748B")
DARK = colors.HexColor("#0F172A")

RISK_COLORS = {
    "CRITICAL": colors.HexColor("#DC2626"),
    "HIGH": colors.HexColor("#EA580C"),
    "MEDIUM": colors.HexColor("#D97706"),
    "LOW": colors.HexColor("#16A34A"),
}
RISK_CHIP_TEXT = {
    "CRITICAL": colors.white,
    "HIGH": colors.white,
    "MEDIUM": colors.HexColor("#1F2937"),
    "LOW": colors.white,
}


class ThreatReportPDF:
    """Builds a single-threat PDF report for one analysis bundle."""

    @staticmethod
    def _score_label(ml):
        return "Uncalibrated heuristic score" if ml.get("method") == "rule_based" else "Model confidence"

    @staticmethod
    def _score_value(ml):
        """Risk points for the fallback, calibrated probability for the ensemble."""
        if ml.get("method") == "rule_based":
            score = ml.get("score")
            return f"{float(score):.1f} / 100" if score is not None else "—"
        return f"{float(ml.get('confidence', 0) or 0) * 100:.1f}%"

    @staticmethod
    def _twin_available(twin):
        return twin.get("reference_available") is not False

    def generate(self, analysis: dict, output_path: str) -> str:
        """Render the report and return the output path."""
        output_path = Path(output_path)
        output_path.parent.mkdir(parents=True, exist_ok=True)

        styles = self._build_styles()
        doc = SimpleDocTemplate(
            str(output_path),
            pagesize=A4,
            rightMargin=1.8 * cm,
            leftMargin=1.8 * cm,
            topMargin=2.0 * cm,
            bottomMargin=1.8 * cm,
            title=f"BankShield Threat Report — {analysis.get('job_id', '')}",
            author="BankShield Threat Intelligence Platform",
        )

        story = []
        story.append(self._classification_banner(styles))
        story += self._cover(analysis, styles)
        story.append(PageBreak())
        story += self._executive_summary(analysis, styles)
        story.append(HRFlowable(width="100%", thickness=1, color=BORDER, spaceAfter=10))
        story += self._risk_dashboard(analysis, styles)
        story += self._file_section(analysis, styles)
        story += self._static_section(analysis, styles)
        story += self._twin_section(analysis, styles)
        story += self._vt_section(analysis, styles)
        story += self._ml_section(analysis, styles)
        story += self._ioc_section(analysis, styles)
        story += self._mitre_section(analysis, styles)
        story += self._graph_section(analysis, styles)
        story += self._narrative_section(analysis, styles)
        story += self._footer(styles)

        doc.build(story)
        return str(output_path)

    # ── styles ───────────────────────────────────────────────────────────
    def _build_styles(self) -> dict:
        ss = getSampleStyleSheet()
        return {
            "title": ParagraphStyle("BS_Title", fontName="Helvetica-Bold", fontSize=26,
                                    textColor=PRIMARY, leading=30, alignment=TA_LEFT),
            "subtitle": ParagraphStyle("BS_Subtitle", fontName="Helvetica", fontSize=13,
                                       textColor=MUTED, leading=18, spaceAfter=6),
            "h1": ParagraphStyle("BS_H1", fontName="Helvetica-Bold", fontSize=15,
                                 textColor=PRIMARY_DARK, spaceBefore=16, spaceAfter=6, leading=18),
            "h2": ParagraphStyle("BS_H2", fontName="Helvetica-Bold", fontSize=11.5,
                                 textColor=DARK, spaceBefore=10, spaceAfter=4, leading=14),
            "body": ss["Normal"],
            "body_small": ParagraphStyle("BS_BodySmall", fontName="Helvetica", fontSize=9,
                                         leading=12, textColor=DARK),
            "muted": ParagraphStyle("BS_Muted", fontName="Helvetica", fontSize=8.5,
                                    leading=11, textColor=MUTED),
            "mono": ParagraphStyle("BS_Mono", fontName="Courier", fontSize=8,
                                   leading=11, textColor=DARK, backColor=BG),
            "chip": ParagraphStyle("BS_Chip", fontName="Helvetica-Bold", fontSize=12,
                                   alignment=TA_CENTER, leading=16),
            "_hero_label": ParagraphStyle("HeroLabel", fontName="Helvetica-Bold", fontSize=14,
                                          textColor=colors.white, alignment=TA_LEFT, leading=18),
        }

    # ── layout helpers ───────────────────────────────────────────────────
    def _classification_banner(self, styles) -> Paragraph:
        return Paragraph(
            "<font size=8 color=white>CONFIDENTIAL — For authorized bank security personnel only</font>",
            ParagraphStyle("Banner", backColor=PRIMARY_DARK, alignment=TA_CENTER,
                           leading=16, spaceAfter=2),
        )

    def _section_header(self, number: str, title: str, styles) -> list:
        return [
            Paragraph(f"<font color=#2563EB>{number}</font>&nbsp;&nbsp;{title}", styles["h1"]),
            HRFlowable(width="100%", thickness=1, color=BORDER, spaceAfter=8),
        ]

    @staticmethod
    def _cell_text(value, limit: int = 400) -> str:
        """Bound a table cell's text so a single row always fits one page.

        Mined strings can be multi-kilobyte payloads; an unsplittable table
        row taller than the frame aborts the whole document. Full values stay
        available in the IOC JSON/STIX bundles.
        """
        text = str(value)
        return text if len(text) <= limit else text[: limit - 1] + "…"

    def _key_value_rows(self, rows: list[list]) -> Table:
        # Values come from the scanned APK (URLs, regexes, payload strings,
        # certificate DNs). ReportLab parses paragraph text as XML, so raw
        # values containing '<' truncate the tag parser and abort the PDF.
        t = Table([[Paragraph(self._escape(self._cell_text(k)), self._style_muted_bold()),
                    Paragraph(self._escape(self._cell_text(v)), self._body_plain())]
                   for k, v in rows], colWidths=["28%", "72%"])
        t.setStyle(TableStyle([
            ("ROWBACKGROUNDS", (0, 0), (-1, -1), [BG, colors.white]),
            ("GRID", (0, 0), (-1, -1), 0.4, BORDER),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("PADDING", (0, 0), (-1, -1), 6),
            ("LEFTPADDING", (0, 0), (0, -1), 8),
        ]))
        return t

    def _style_muted_bold(self):
        return ParagraphStyle("_kvk", fontName="Helvetica-Bold", fontSize=9, textColor=PRIMARY)

    def _body_plain(self):
        return ParagraphStyle("_kvv", fontName="Helvetica", fontSize=9, leading=12.5, textColor=DARK)

    def _risk_chip(self, text: str, styles) -> Paragraph:
        color = RISK_COLORS.get(text, colors.HexColor("#64748B"))
        fg = RISK_CHIP_TEXT.get(text, colors.white)
        return Paragraph(
            f"<font color={fg.hexval()}>{self._escape(str(text))}</font>",
            ParagraphStyle("Chip", backColor=color, alignment=TA_CENTER, leading=18,
                           fontName="Helvetica-Bold", fontSize=13),
        )

    # ── cover ────────────────────────────────────────────────────────────
    def _cover(self, analysis: dict, styles) -> list:
        intake = analysis.get("intake") or {}
        static = analysis.get("static") or {}
        ml = analysis.get("ml") or {}
        twin = analysis.get("twin") or {}
        risk_class = ml.get("risk_class") or twin.get("risk_classification") or "UNKNOWN"
        risk_color = RISK_COLORS.get(risk_class, MUTED)

        elements = [
            Spacer(1, 1.2 * cm),
            Paragraph("🛡 BankShield", styles["title"]),
            Paragraph("APK Threat Intelligence Report", styles["subtitle"]),
            Spacer(1, 0.6 * cm),
            HRFlowable(width="100%", thickness=2, color=PRIMARY, spaceAfter=20),
        ]

        # Risk score hero panel
        hero = Table(
            [[
                Paragraph("RISK CLASSIFICATION", styles["_hero_label"]),
                Paragraph(
                    f"{self._escape(str(risk_class))}<br/>"
                    f"<font size=9 color=#64748B>{self._escape(str(self._score_label(ml)))} "
                    f"{self._escape(str(self._score_value(ml)))}</font>",
                    ParagraphStyle("HeroScore", fontName="Helvetica-Bold", fontSize=26,
                                   textColor=risk_color, leading=30, alignment=TA_CENTER),
                ),
            ]],
            colWidths=["55%", "45%"],
            style=TableStyle([
                ("BACKGROUND", (0, 0), (0, 0), PRIMARY_DARK),
                ("BACKGROUND", (1, 0), (1, 0), colors.HexColor("#EEF2FF")),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("TOPPADDING", (0, 0), (-1, -1), 10),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 10),
            ]),
        )
        elements.append(hero)
        elements.append(Spacer(1, 0.8 * cm))

        # File identity table
        elements.append(Paragraph("SAMPLE IDENTITY", styles["h2"]))
        rows = [
            ("File name", intake.get("file_name", "—")),
            ("Package", (static.get("manifest") or {}).get("package_name", "—")),
            ("SHA-256", intake.get("sha256", "—")),
            ("File size", f"{intake.get('file_size_bytes', 0):,} bytes"),
            ("DEX files", intake.get("dex_count", "—")),
            ("Analysis date", datetime.datetime.now(datetime.timezone.utc).strftime("%B %d, %Y %H:%M UTC")),
            ("Report ID", analysis.get("job_id", "N/A")),
        ]
        elements.append(self._key_value_rows(rows))
        elements.append(Spacer(1, 1.0 * cm))

        elements.append(Paragraph(
            "This report was generated automatically by the BankShield threat-intelligence "
            "platform from static analysis, app-twin comparison, VirusTotal reputation, ML "
            "risk scoring, GenAI narrative, knowledge-graph linkage and IOC extraction.",
            styles["muted"],
        ))
        return elements

    # ── sections ─────────────────────────────────────────────────────────
    def _executive_summary(self, analysis: dict, styles) -> list:
        genai = analysis.get("genai") or {}
        narrative = genai.get("narrative", "")
        elements = self._section_header("1", "EXECUTIVE SUMMARY", styles)

        summary = narrative
        # Pull out the EXECUTIVE SUMMARY paragraph if the narrative is structured.
        if "EXECUTIVE SUMMARY" in narrative:
            chunk = narrative.split("EXECUTIVE SUMMARY", 1)[1]
            summary = chunk.split("\n\n")[1] if "\n\n" in chunk else chunk
        elements.append(Paragraph(self._escape(summary.strip() or "No narrative available."),
                                  self._body_plain()))
        return elements

    def _risk_dashboard(self, analysis: dict, styles) -> list:
        ml = analysis.get("ml") or {}
        twin = analysis.get("twin") or {}
        elements = self._section_header("2", "RISK SCORE DASHBOARD", styles)

        risk_class = ml.get("risk_class") or twin.get("risk_classification") or "UNKNOWN"
        elements.append(self._risk_chip(risk_class, styles))
        elements.append(Spacer(1, 0.3 * cm))

        rows = [
            ("App-Twin tamper score",
             f"{twin.get('tamper_risk_score', 0) or 0:.0f} / 100" if self._twin_available(twin)
             else "Not measured (no reference)"),
            ("Twin similarity (UI)",
             f"{twin.get('twin_similarity_score', 0) or 0:.1f}%" if self._twin_available(twin)
             else "Not measured (no reference)"),
            (self._score_label(ml), self._score_value(ml)),
            ("ML scoring method", ml.get("method", "—")),
            ("C2 confirmed", "Yes" if twin.get("c2_confirmed") else "No"),
            ("VirusTotal detection",
             self._vt_brief(analysis.get("vt") or {})),
        ]
        elements.append(self._key_value_rows(rows))
        elements.append(Spacer(1, 0.3 * cm))

        probs = ml.get("probabilities") or {}
        if probs:
            bands = [["Risk class", "Heuristic estimate" if ml.get("method") == "rule_based" else "Probability"]]
            for cls in ("LOW", "MEDIUM", "HIGH", "CRITICAL"):
                if cls in probs:
                    bands.append([cls, f"{float(probs[cls]) * 100:.1f}%"])
            t = Table(bands, colWidths=["50%", "50%"])
            t.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), PRIMARY),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("GRID", (0, 0), (-1, -1), 0.4, BORDER),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [BG, colors.white]),
                ("FONTSIZE", (0, 0), (-1, -1), 9),
                ("PADDING", (0, 0), (-1, -1), 6),
            ]))
            elements.append(t)
        return elements

    def _file_section(self, analysis: dict, styles) -> list:
        intake = analysis.get("intake") or {}
        elements = self._section_header("3", "FILE & HASH IDENTIFICATION", styles)
        rows = [
            ("File name", intake.get("file_name", "—")),
            ("File size (bytes)", f"{intake.get('file_size_bytes', 0):,}"),
            ("DEX count", intake.get("dex_count", "—")),
            ("MD5", intake.get("md5", "—")),
            ("SHA-1", intake.get("sha1", "—")),
            ("SHA-256", intake.get("sha256", "—")),
            ("Cache hit", intake.get("cache_hit", False)),
        ]
        elements.append(self._key_value_rows(rows))
        return elements

    def _static_section(self, analysis: dict, styles) -> list:
        static = analysis.get("static") or {}
        manifest = static.get("manifest") or {}
        perms = static.get("permissions") or {}
        cert = static.get("certificate") or {}
        strings = static.get("strings") or {}

        elements = self._section_header("4", "STATIC ANALYSIS", styles)

        elements.append(Paragraph("Application Manifest", styles["h2"]))
        sdk = manifest.get("sdk_levels") or {}
        rows = [
            ("Package name", manifest.get("package_name", "—")),
            ("Version", manifest.get("version_name", "—")),
            ("Min SDK", sdk.get("min") or manifest.get("min_sdk", "—")),
            ("Target SDK", sdk.get("target") or manifest.get("target_sdk", "—")),
            ("Exported components", len(manifest.get("exported_components") or [])),
        ]
        elements.append(self._key_value_rows(rows))
        elements.append(Spacer(1, 0.3 * cm))

        elements.append(Paragraph("Permissions by risk tier", styles["h2"]))
        perm_rows = []
        for tier in ("CRITICAL", "HIGH", "MEDIUM"):
            items = perms.get(tier) or []
            perm_rows.append([tier, ", ".join(items) if items else "None"])
        if perm_rows:
            t = Table(perm_rows, colWidths=["18%", "82%"])
            t.setStyle(TableStyle([
                ("ROWBACKGROUNDS", (0, 0), (-1, -1), [BG, colors.white]),
                ("GRID", (0, 0), (-1, -1), 0.4, BORDER),
                ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 8.5),
                ("PADDING", (0, 0), (-1, -1), 6),
            ]))
            elements.append(t)
        elements.append(Spacer(1, 0.3 * cm))

        risk_summary = perms.get("risk_summary") or {}
        elements.append(Paragraph("Overall permission risk: "
                                  f"{risk_summary.get('overall_risk', 'UNKNOWN')}",
                                  self._body_plain()))

        elements.append(Paragraph("Signing Certificate", styles["h2"]))
        cert_rows = [
            ("Fingerprint (SHA-256)", cert.get("sha256_fingerprint", "—")),
            ("Issuer", cert.get("issuer", "—")),
            ("Subject", cert.get("subject", "—")),
            ("Self-signed", "Yes" if cert.get("is_self_signed") else "No"),
            ("Debug certificate", "Yes" if cert.get("is_debug_cert") else "No"),
            ("Validity", f"{cert.get('validity_days', 0)} days"),
            ("Days since issued", cert.get("days_since_issued", 0)),
        ]
        elements.append(self._key_value_rows(cert_rows))
        elements.append(Spacer(1, 0.3 * cm))

        elements.append(Paragraph("Suspicious strings / IOCs mined from code", styles["h2"]))
        findings = strings.get("findings") or {}
        str_rows = [
            ("IP addresses", ", ".join(findings.get("ip_address", [])[:8]) or "None"),
            ("HTTP URLs", ", ".join(findings.get("url_http", [])[:8]) or "None"),
            ("OTP patterns", ", ".join(findings.get("otp_regex", [])[:5]) or "None"),
            ("Banking keywords", ", ".join(findings.get("banking_keywords", [])[:8]) or "None"),
            ("Suspicious commands", ", ".join(findings.get("suspicious_commands", [])[:5]) or "None"),
            ("Base64 payloads", ", ".join(findings.get("base64_payload", [])[:3]) or "None"),
        ]
        elements.append(self._key_value_rows(str_rows))
        return elements

    def _twin_section(self, analysis: dict, styles) -> list:
        twin = analysis.get("twin") or {}
        elements = self._section_header("5", "APP-TWIN DETECTION (DIGITAL TWIN ENGINE)", styles)

        if twin.get("status") != "MATCHED":
            elements.append(Paragraph(
                self._escape(
                    "No match against the PSB reference registry. Tamper engine: "
                    f"{twin.get('status', 'NO_MATCH')} — {twin.get('message', '')}"
                ),
                self._body_plain(),
            ))
            elements.append(Spacer(1, 0.3 * cm))
            elements.append(self._key_value_rows([
                ("Matched real app", twin.get("matched_real_app", "No match found")),
                ("Tamper risk score", f"{twin.get('tamper_risk_score', 0) or 0:.0f} / 100"
                 if self._twin_available(twin) else "Not measured (no reference)"),
            ]))
            return elements

        rows = [
            ("Matched real app", twin.get("matched_real_app", "—")),
            ("Tamper risk score", f"{twin.get('tamper_risk_score', 0) or 0:.0f} / 100"
             if self._twin_available(twin) else "Not measured (no reference)"),
            ("Risk classification", twin.get("risk_classification", "—") if self._twin_available(twin) else "UNKNOWN"),
            ("Twin similarity (UI)", f"{twin.get('twin_similarity_score', 0) or 0:.1f}%"
             if self._twin_available(twin) else "Not measured (no reference)"),
            ("Injected classes", ", ".join(twin.get("injected_classes", [])[:6]) or "None"),
            ("C2 servers", ", ".join(twin.get("c2_servers", [])[:6]) or "None"),
            ("C2 confirmed", "Yes" if twin.get("c2_confirmed") else "No"),
        ]
        elements.append(self._key_value_rows(rows))
        elements.append(Spacer(1, 0.3 * cm))

        levels = twin.get("levels") or {}
        level_rows = [["Level", "Comparison", "Score / status"]]
        level_names = {
            "L1": "Certificate",
            "L2": "Manifest",
            "L3": "Code classes",
            "L4": "UI hashing",
            "L5": "Network endpoints",
        }
        for key in ("L1", "L2", "L3", "L4", "L5"):
            lvl = levels.get(key) or {}
            status = lvl.get("status", "—")
            score = lvl.get("level_score")
            level_rows.append([
                key,
                level_names.get(key, key),
                f"{score:.0f}/100" if score is not None else status,
            ])
        t = Table(level_rows, colWidths=["15%", "35%", "50%"])
        t.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), PRIMARY),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("GRID", (0, 0), (-1, -1), 0.4, BORDER),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [BG, colors.white]),
            ("FONTSIZE", (0, 0), (-1, -1), 8.5),
            ("PADDING", (0, 0), (-1, -1), 6),
        ]))
        elements.append(t)
        return elements

    def _vt_section(self, analysis: dict, styles) -> list:
        vt = analysis.get("vt") or {}
        elements = self._section_header("6", "VIRUSTOTAL REPUTATION", styles)

        if vt.get("status") not in ("COMPLETED", "CACHE_HIT"):
            elements.append(Paragraph(
                self._escape(
                    f"VirusTotal lookup: {vt.get('status', 'NOT_RUN')}"
                    + (f" — {vt.get('message', '')}" if vt.get("message") else "")
                ),
                self._body_plain(),
            ))
            return elements

        rows = [
            ("Detection ratio",
             f"{vt.get('malicious_count', 0)} / {vt.get('total_engines', 0)} engines"),
            ("Malicious engines", vt.get("malicious_count", 0)),
            ("Suspicious engines", vt.get("suspicious_count", 0)),
            ("Harmless engines", vt.get("harmless_count", 0)),
            ("Reputation score", vt.get("reputation", "—")),
            ("Threat label", vt.get("threat_label", "—")),
        ]
        elements.append(self._key_value_rows(rows))

        flagged = vt.get("top_flagged_engines") or []
        if flagged:
            elements.append(Paragraph("Top flagged engines", styles["h2"]))
            rows2 = [["Engine", "Category", "Result"]] + [
                [e.get("engine", ""), e.get("category", ""), e.get("result", "")]
                for e in flagged[:8]
            ]
            t = Table(rows2, colWidths=["30%", "20%", "50%"])
            t.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), PRIMARY),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("GRID", (0, 0), (-1, -1), 0.4, BORDER),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [BG, colors.white]),
                ("FONTSIZE", (0, 0), (-1, -1), 8),
                ("PADDING", (0, 0), (-1, -1), 5),
            ]))
            elements.append(t)
        return elements

    def _ml_section(self, analysis: dict, styles) -> list:
        ml = analysis.get("ml") or {}
        elements = self._section_header("7", "ML RISK SCORING", styles)

        rows = [
            ("Risk class", ml.get("risk_class", "—")),
            ("Method", ml.get("method", "—")),
            ("Model version", ml.get("model_version", "—")),
            (self._score_label(ml), self._score_value(ml)),
        ]
        elements.append(self._key_value_rows(rows))
        elements.append(Spacer(1, 0.3 * cm))

        explanation = ml.get("explanation") or {}
        top = explanation.get("top_features") or []
        if top:
            elements.append(Paragraph("Top model explanations (SHAP)", styles["h2"]))
            rows2 = [["Feature", "Contribution"]]
            for entry in top[:8]:
                rows2.append([entry.get("feature", ""), f"{float(entry.get('contribution', 0)):+.3f}"])
            t = Table(rows2, colWidths=["75%", "25%"])
            t.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), PRIMARY),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("GRID", (0, 0), (-1, -1), 0.4, BORDER),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [BG, colors.white]),
                ("FONTSIZE", (0, 0), (-1, -1), 8.5),
                ("PADDING", (0, 0), (-1, -1), 5),
            ]))
            elements.append(t)
        return elements

    def _ioc_section(self, analysis: dict, styles) -> list:
        from pipeline.stage9_report.ioc_exporter import IOCExporter

        data = IOCExporter().collect(analysis)

        elements = self._section_header("8", "INDICATORS OF COMPROMISE (IOCs)", styles)

        rows = [["Type", "Indicator", "Source"]]
        for h in ("md5", "sha1", "sha256"):
            rows.append(["File hash", data["file_hashes"].get(h, ""), f"Intake ({h.upper()})"])
        for fp in data["malicious_cert_fingerprints"]:
            rows.append(["Certificate", fp, "Signing certificate"])
        for ip in data["malicious_ips"]:
            rows.append(["C2 IP", ip, "App-twin L5"])
        for dom in data["malicious_domains"]:
            rows.append(["C2 domain", dom, "App-twin L5"])
        for cls in data["injected_classes"]:
            rows.append(["Java class", cls, "App-twin L3"])
        rows.append(["Package", data["package_name"], "Manifest"])

        t = Table(rows, colWidths=["18%", "52%", "30%"])
        t.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), PRIMARY),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTNAME", (0, 1), (1, -1), "Courier"),
            ("GRID", (0, 0), (-1, -1), 0.4, BORDER),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [BG, colors.white]),
            ("FONTSIZE", (0, 0), (-1, -1), 7.5),
            ("PADDING", (0, 0), (-1, -1), 5),
        ]))
        elements.append(t)
        return elements

    def _mitre_section(self, analysis: dict, styles) -> list:
        genai = analysis.get("genai") or {}
        techniques = genai.get("mitre_techniques") or []
        elements = self._section_header("9", "MITRE ATT&CK — MOBILE TECHNIQUES", styles)

        if not techniques:
            elements.append(Paragraph("No MITRE techniques mapped.", self._body_plain()))
            return elements

        rows = [["ID", "Technique", "Tactic"]]
        for t in techniques:
            rows.append([t.get("id", ""), t.get("name", ""), t.get("tactic", "")])
        tbl = Table(rows, colWidths=["14%", "56%", "30%"])
        tbl.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), PRIMARY),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("GRID", (0, 0), (-1, -1), 0.4, BORDER),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [BG, colors.white]),
            ("FONTSIZE", (0, 0), (-1, -1), 8.5),
            ("PADDING", (0, 0), (-1, -1), 6),
        ]))
        elements.append(tbl)
        return elements

    def _graph_section(self, analysis: dict, styles) -> list:
        graph = analysis.get("graph") or {}
        elements = self._section_header("10", "KNOWLEDGE GRAPH LINKAGES", styles)

        if graph.get("status") != "COMPLETED":
            elements.append(Paragraph(
                self._escape(
                    f"Knowledge graph: {graph.get('status', 'NOT_RUN')}"
                    + (f" — {graph.get('message', '')}" if graph.get('message') else "")
                ),
                self._body_plain(),
            ))
            return elements

        rows = [
            ("Node types written", ", ".join(graph.get("nodes_created", [])) or "—"),
            ("Relationship types", ", ".join(graph.get("relationships_created", [])) or "—"),
            ("Campaign linkages", graph.get("total_linked_apks", 0)),
        ]
        elements.append(self._key_value_rows(rows))

        if graph.get("message"):
            elements.append(Spacer(1, 0.2 * cm))
            elements.append(Paragraph(self._escape(str(graph["message"])), self._body_plain()))

        if graph.get("campaign_linkages"):
            elements.append(Paragraph("Linked samples", styles["h2"]))
            rows2 = [["SHA-256", "Link type", "Campaign"]] + [
                [l.get("sha256", ""), l.get("link_type", ""), l.get("campaign_name", "")]
                for l in graph.get("campaign_linkages", [])[:10]
            ]
            t = Table(rows2, colWidths=["52%", "24%", "24%"])
            t.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), PRIMARY),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("GRID", (0, 0), (-1, -1), 0.4, BORDER),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [BG, colors.white]),
                ("FONTSIZE", (0, 0), (-1, -1), 7.5),
                ("PADDING", (0, 0), (-1, -1), 5),
            ]))
            elements.append(t)
        return elements

    def _narrative_section(self, analysis: dict, styles) -> list:
        genai = analysis.get("genai") or {}
        narrative = genai.get("narrative", "")
        elements = self._section_header("11", "AI THREAT NARRATIVE", styles)

        elements.append(Paragraph(
            self._escape(
                f"Generated via {genai.get('method', 'template')}"
                + (f" ({genai.get('model_used', 'template')})" if genai.get("model_used") else "")
                + (f" — fallback: {genai.get('fallback_reason', '')}" if genai.get("fallback_reason") else "")
            ),
            styles["muted"],
        ))
        elements.append(Spacer(1, 0.2 * cm))

        # Render narrative sectioned text as paragraphs. The narrative quotes
        # strings mined from the APK, so it must be XML-escaped like any other
        # untrusted text.
        for block in self._split_narrative(narrative):
            elements.append(Paragraph(self._escape(block), self._body_plain()))
            elements.append(Spacer(1, 0.15 * cm))
        return elements

    def _footer(self, styles) -> list:
        return [
            Spacer(1, 0.6 * cm),
            HRFlowable(width="100%", thickness=1.5, color=PRIMARY, spaceAfter=6),
            Paragraph(
                "BankShield v1.2 — Automated threat-intelligence report. "
                "Review by a qualified security analyst is recommended before "
                "operational action. Report to CERT-In for HIGH/CRITICAL findings.",
                styles["muted"],
            ),
        ]

    # ── helpers ──────────────────────────────────────────────────────────
    @staticmethod
    def _escape(text: str) -> str:
        """Escape XML special chars for reportlab paragraphs."""
        return (text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
                .replace("\n", "<br/>"))

    @staticmethod
    def _split_narrative(narrative: str) -> list[str]:
        """Split a narrative into a list of paragraph blocks."""
        blocks = []
        current = []
        for line in (narrative or "").splitlines():
            if line.strip().isupper() or (line.strip() and line.strip().split(" ")[0].isdigit()):
                if current:
                    blocks.append(ThreatReportPDF._escape("\n".join(current)))
                    current = []
                blocks.append(ThreatReportPDF._escape(line.strip()))
            elif line.strip():
                current.append(line.strip())
            if not line.strip() and current:
                blocks.append(ThreatReportPDF._escape("\n".join(current)))
                current = []
        if current:
            blocks.append(ThreatReportPDF._escape("\n".join(current)))
        return blocks or [ThreatReportPDF._escape("(no narrative)")]

    @staticmethod
    def _vt_brief(vt: dict) -> str:
        if vt.get("status") not in ("COMPLETED", "CACHE_HIT"):
            return vt.get("status", "NOT_RUN")
        return f"{vt.get('malicious_count', 0)}/{vt.get('total_engines', 0)} engines flagged"
