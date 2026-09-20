"""Stage 7 — Prompt builder for the GenAI narrative.

Turns the structured evidence bundle (Stages 1–6 output) into a
detailed, factual prompt for a local Ollama model. The prompt is built
purely from observed evidence so the model has no room to speculate:
class names, IPs, permissions and the ML verdict are all cited verbatim.
"""

from typing import Any

SYSTEM_PROMPT = """
You are a cybersecurity analyst specializing in mobile banking fraud for Indian banks.
You write threat analysis reports for bank security officers who are NOT technical experts.
Use clear, non-jargon language. Be specific — always cite the actual class names,
IP addresses, and permissions found. Be factual and do not speculate beyond the evidence.
Write in a structured format with an Executive Summary, Key Findings, and Recommended Actions.
"""


def build_narrative_prompt(evidence: dict, techniques: list[dict] | None = None) -> str:
    """Construct a detailed, structured prompt from the evidence bundle.

    ``evidence`` is produced by ``pipeline.stage7_genai.narrative.build_evidence``.
    ``techniques`` is the deterministic MITRE mapping (from
    ``mitre_mapper.map_techniques``); it is cited verbatim so the model
    stays faithful to the detected behaviour instead of guessing.
    """
    top_factors = evidence.get("top_factors") or []
    factor_lines = "\n".join(
        f"- {f.get('label', f.get('feature', '?'))}: "
        f"{f.get('contribution', 0):+.3f} contribution to risk"
        for f in top_factors[:6]
    ) or "- (no model factors available)"

    mitre_lines = "\n".join(
        f"- {t['id']} {t['name']} ({t['tactic']})"
        for t in (techniques or [])
    ) or "- (no techniques detected)"

    injected = ", ".join(evidence.get("injected_classes") or []) or "None detected"
    c2 = ", ".join(evidence.get("c2_servers") or []) or "None confirmed"
    critical_perms = ", ".join(evidence.get("critical_permissions") or []) or "None"

    cert = evidence.get("certificate") or {}
    twin = evidence.get("twin") or {}
    vt = evidence.get("vt") or {}

    dynamic_facts = ""
    if evidence.get("dynamic"):
        dyn = evidence["dynamic"]
        dynamic_facts = f"""
Dynamic Sandbox Execution Findings:
- Overlay attack detected: {dyn.get('overlay_detected', False)}
- Data exfiltration confirmed: {dyn.get('data_exfiltrated', False)}
- C2 connections made during execution: {dyn.get('c2_connection_count', 0)}
- Shell execution observed: {dyn.get('shell_execution', False)}
"""

    vt_facts = ""
    if vt.get("status") == "COMPLETED":
        vt_facts = f"""
VirusTotal Reputation:
- {vt.get('malicious_count', 0)}/{vt.get('total_engines', 0)} engines flagged the file
- Threat label: {vt.get('threat_label') or 'unavailable'}
- Detection ratio: {vt.get('detection_ratio', 0.0)}
"""

    return f"""
Analyze the following Android APK threat intelligence data and write a complete threat report.

=== ANALYSIS SUMMARY ===
APK Package Name: {evidence.get('package_name', 'Unknown')}
APK File: {evidence.get('file_name', 'Unknown')}
Risk Classification: {evidence.get('risk_class', 'UNKNOWN')} ({evidence.get('score_label', 'model confidence')} {evidence.get('confidence', 0.0):.1%})
Matched Real PSB App: {twin.get('matched_real_app', 'No match found')}
UI Similarity to Real App: {twin.get('twin_similarity', 0)}%

=== CERTIFICATE FINDINGS ===
Self-signed certificate: {cert.get('is_self_signed', 'Unknown')}
Certificate issuer: {cert.get('issuer', 'Unknown')}
Days since certificate was created: {cert.get('days_since_issued', 'Unknown')}
Certificate validity (days): {cert.get('validity_days', 'Unknown')}
Certificate known as malicious: {cert.get('known_malicious_cert', False)}

=== INJECTED MALICIOUS CODE ===
Injected classes found: {injected}
Critical permissions added to clone: {critical_perms}

=== COMMAND AND CONTROL (C2) ===
C2 servers identified: {c2}
Twin tamper risk score: {twin.get('tamper_score', 0)}/100

{dynamic_facts}
{vt_facts}
=== MITRE ATT&CK TECHNIQUES DETECTED ===
{mitre_lines}

=== TOP RISK FACTORS (from AI model) ===
{factor_lines}

Write the threat report with these sections:
1. EXECUTIVE SUMMARY (2-3 sentences for a bank manager — no jargon)
2. THREAT CLASSIFICATION (state the attack type and severity clearly)
3. KEY TECHNICAL FINDINGS (bullet points, cite specific class names and IPs)
4. HOW THE ATTACK WORKS (step-by-step in plain English: how a victim gets infected and what happens)
5. MITRE ATT&CK TECHNIQUES (list applicable technique IDs and names)
6. IMMEDIATE RECOMMENDED ACTIONS (numbered list for the bank security team)
7. CERT-In REPORTING NOTE (one line: should this be reported to CERT-In? Y/N and why)
"""
