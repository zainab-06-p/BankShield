"""Stage 7 — Narrative generation orchestrator.

Turns the structured Stages 1–6 output into a plain-English threat
narrative for a bank security officer, plus MITRE ATT&CK technique
mappings.

Design notes:
  * The narrative is *always* produced. If Ollama is enabled and
    reachable the text comes from the LLM (``method: "ollama"``); if it
    is disabled, missing or unreachable, a deterministic
    evidence-driven template is used instead (``method: "template"``)
    so the report never depends on an external service. The ``method``
    and optional ``fallback_reason`` fields tell consumers which path
    produced the text.
  * The template narrative only asserts what the evidence supports —
    it never speculates beyond the observed signals.
"""

import time

from loguru import logger

from pipeline.stage7_genai.mitre_mapper import map_techniques
from pipeline.stage7_genai.ollama_client import OllamaClient, OllamaClientError
from pipeline.stage7_genai.prompt_builder import SYSTEM_PROMPT, build_narrative_prompt

RISK_CLASSES = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]

# Feature-group label prefixes used to humanize SHAP feature names.
_GROUP_LABELS = {
    "perm": "Permission",
    "cert": "Certificate",
    "manifest": "Manifest",
    "str": "Code/String",
    "twin": "App-twin",
    "dyn": "Dynamic behavior",
}

# Token abbreviations expanded in humanized feature names.
_TOKEN_EXPANSIONS = {
    "otp": "OTP", "c2": "C2", "sms": "SMS", "ip": "IP", "url": "URL",
    "sdk": "SDK", "ui": "UI", "kb": "KB", "base64": "Base64", "dex": "DEX",
    "api": "API", "imsi": "IMSI", "apk": "APK",
}


def humanize_feature(feature: str) -> str:
    """Turn a feature name (``perm_read_sms``) into a human label
    (``Permission: read SMS``)."""
    group = ""
    for prefix, label in _GROUP_LABELS.items():
        if feature.startswith(prefix + "_"):
            group, feature = label, feature[len(prefix) + 1:]
            break
    tokens = [_TOKEN_EXPANSIONS.get(t, t) for t in feature.split("_")]
    label = " ".join(tokens)
    return f"{group}: {label}" if group else label


def build_evidence(analysis: dict) -> dict:
    """Extract the facts a narrative needs from the full analysis bundle.

    Never raises: every stage output is treated as optional so a partial
    or empty analysis still yields a usable (if sparse) evidence bundle.
    """
    static = analysis.get("static") or {}
    twin = analysis.get("twin") or {}
    vt = analysis.get("vt") or {}
    features = analysis.get("features") or {}
    ml = analysis.get("ml") or {}
    intake = analysis.get("intake") or {}

    cert = static.get("certificate") or {}
    perms = static.get("permissions") or {}
    manifest = static.get("manifest") or {}
    explanation = ml.get("explanation") or {}

    top_factors = []
    for entry in (explanation.get("top_features") or [])[:6]:
        feature = entry.get("feature", "")
        if feature:
            top_factors.append({
                "feature": feature,
                "label": humanize_feature(feature),
                "contribution": entry.get("contribution", 0.0),
            })

    twin_similarity = twin.get("twin_similarity_score") or 0
    tamper_score = twin.get("tamper_risk_score") or 0
    l4 = (twin.get("levels") or {}).get("L4") or {}

    vt_facts = {}
    if vt.get("status") in ("COMPLETED", "CACHE_HIT"):
        vt_facts = {
            "status": vt.get("status"),
            "malicious_count": vt.get("malicious_count", 0),
            "total_engines": vt.get("total_engines", 0),
            "detection_ratio": vt.get("detection_ratio", 0.0),
            "threat_label": vt.get("threat_label"),
        }

    return {
        "package_name": manifest.get("package_name", "Unknown"),
        "file_name": intake.get("file_name", "Unknown"),
        "sha256": intake.get("sha256", ""),
        "risk_class": ml.get("risk_class", "UNKNOWN"),
        "confidence": ml.get("confidence", 0.0),
        "score": ml.get("score"),
        "method": ml.get("method"),
        "score_label": "uncalibrated heuristic score" if ml.get("method") == "rule_based" else "model confidence",
        "score_text": (
            f"{float(ml.get('score')):.1f}/100"
            if ml.get("method") == "rule_based" and ml.get("score") is not None
            else f"{float(ml.get('confidence', 0.0)):.1%}"
        ),
        "probabilities": ml.get("probabilities") or {},
        "top_factors": top_factors,
        "twin": {
            "matched_real_app": twin.get("matched_real_app", "No match found"),
            "twin_similarity": float(twin_similarity or 0),
            "tamper_score": float(tamper_score or 0),
            "visual_clone": l4.get("classification") == "CONFIRMED_VISUAL_CLONE",
        },
        "injected_classes": twin.get("injected_classes") or [],
        "c2_servers": twin.get("c2_servers") or [],
        "critical_permissions": perms.get("CRITICAL") or [],
        "high_permissions": perms.get("HIGH") or [],
        "certificate": {
            "is_self_signed": cert.get("is_self_signed", False),
            "issuer": cert.get("issuer", "Unknown"),
            "days_since_issued": cert.get("days_since_issued", 0),
            "validity_days": cert.get("validity_days", 0),
            "known_malicious_cert": cert.get("known_malicious_cert", False),
        },
        "sms_filter": bool((manifest.get("intent_filters") or []) and
                           any("SMS_RECEIVED" in f for f in manifest.get("intent_filters") or [])),
        "boot_filter": bool((manifest.get("intent_filters") or []) and
                            any("BOOT_COMPLETED" in f for f in manifest.get("intent_filters") or [])),
        "exported_count": len(manifest.get("exported_components") or []),
        "vt": vt_facts,
        "dynamic": analysis.get("dynamic") if (analysis.get("dynamic") or {}).get("status") == "COMPLETED" else None,
        "features": features.get("feature_vector"),
    }


def _risk_description(risk_class: str) -> str:
    return {
        "LOW": "Low risk — the application shows no meaningful malicious signals.",
        "MEDIUM": "Medium risk — the application exhibits several suspicious indicators that warrant review and restriction.",
        "HIGH": "High risk — the application behaves like a malicious banking trojan or clone and should be blocked.",
        "CRITICAL": "Critical risk — the application is almost certainly a fraudulent clone or trojan designed to steal credentials and one-time passwords.",
    }.get(risk_class, "Unknown risk level.")


def _attack_steps(evidence: dict) -> list[str]:
    steps = []
    pkg = evidence.get("package_name", "Unknown")
    twin = evidence.get("twin") or {}
    cert = evidence.get("certificate") or {}
    injected = evidence.get("injected_classes") or []
    c2 = evidence.get("c2_servers") or []

    steps.append(
        f"The victim installs the application '{pkg}', believing it to be a legitimate banking app."
    )
    if twin.get("visual_clone") or twin.get("matched_real_app") != "No match found":
        steps.append(
            f"It is a close replica of '{twin.get('matched_real_app')}' "
            f"(UI similarity {twin.get('twin_similarity', 0):.0f}%), designed to pass as the real app."
        )
    if cert.get("is_self_signed"):
        steps.append(
            "It was signed with an unverified/self-signed certificate rather than the "
            "official signing key, a hallmark of a tampered or re-packaged application."
        )
    if evidence.get("sms_filter"):
        steps.append(
            "It registers an SMS receiver and reads incoming messages, silently "
            "capturing one-time passwords and banking alerts."
        )
    if evidence.get("boot_filter"):
        steps.append("It registers a boot receiver so it can restart automatically after a device reboot.")
    if "SYSTEM_ALERT_WINDOW" in evidence.get("critical_permissions", []):
        steps.append("It can draw overlay windows on top of the legitimate app to phish credentials.")
    if "BIND_ACCESSIBILITY_SERVICE" in evidence.get("critical_permissions", []):
        steps.append(
            "It abuses the Accessibility Service, which lets it read screen content and capture keystrokes."
        )
    if "BIND_DEVICE_ADMIN" in evidence.get("critical_permissions", []):
        steps.append("It requests device-administrator privileges, which makes removal difficult.")
    if injected:
        steps.append(
            f"It ships injected code ({', '.join(injected[:5])}) that the original application did not contain."
        )
    if c2:
        steps.append(
            f"It maintains contact with command-and-control infrastructure "
            f"({', '.join(c2[:5])}) to exfiltrate data and receive instructions."
        )
    if evidence.get("dynamic"):
        dyn = evidence["dynamic"]
        if dyn.get("data_exfiltrated"):
            steps.append("During execution it was observed exfiltrating data from the device.")
        if dyn.get("overlay_detected"):
            steps.append("Dynamic analysis confirmed it displaying overlay windows.")
    return steps


def _recommended_actions(evidence: dict) -> list[str]:
    actions = []
    pkg = evidence.get("package_name", "Unknown")
    risk = evidence.get("risk_class", "UNKNOWN")
    c2 = evidence.get("c2_servers") or []

    if risk in ("HIGH", "CRITICAL"):
        actions.append(f"Block the package '{pkg}' across endpoints and mobile device management policies.")
    if risk in ("MEDIUM", "HIGH", "CRITICAL"):
        actions.append("Advise customers who may have installed the app to uninstall it immediately.")
    if evidence.get("sms_filter") or evidence.get("critical_permissions"):
        actions.append(
            "Monitor affected accounts for unauthorized transactions and invalidate any "
            "credentials or OTPs that may have been exposed."
        )
    if "BIND_ACCESSIBILITY_SERVICE" in evidence.get("critical_permissions", []):
        actions.append("Review and revoke Accessibility Service grants granted to the app.")
    if c2:
        actions.append("Publish the confirmed C2 indicators of compromise to your threat-intel feeds and blocklist.")
    if risk in ("HIGH", "CRITICAL"):
        actions.append("Report the sample to CERT-In with the SHA-256 and IOCs.")
    if not actions:
        actions.append("No immediate action required beyond routine monitoring.")
    return actions


def _cert_in_note(evidence: dict) -> str:
    risk = evidence.get("risk_class", "UNKNOWN")
    c2 = evidence.get("c2_servers") or []
    if risk == "CRITICAL":
        return "Yes — this is a confirmed-fraudulent application targeting banking customers; report to CERT-In."
    if risk == "HIGH":
        return "Yes — report to CERT-In given the C2 / cloning indicators."
    if risk == "MEDIUM":
        return "Consider — monitor and report if any credential-theft indicator is confirmed."
    return "No — no reportable indicators were observed."


def build_template_narrative(evidence: dict, techniques: list[dict]) -> str:
    """Deterministic, evidence-driven narrative (no LLM required)."""
    pkg = evidence.get("package_name", "Unknown")
    risk = evidence.get("risk_class", "UNKNOWN")
    score_text = evidence.get("score_text", "—")
    twin = evidence.get("twin") or {}
    injected = evidence.get("injected_classes") or []
    c2 = evidence.get("c2_servers") or []
    critical_perms = evidence.get("critical_permissions") or []
    cert = evidence.get("certificate") or {}
    top = evidence.get("top_factors") or []

    factor_lines = "\n".join(
        f"  - {f.get('label', f.get('feature'))}: contributes "
        f"{f.get('contribution', 0):+.2f} to the risk verdict"
        for f in top[:4]
    ) or "  - (no model explanation available)"

    findings = []
    findings.append(
        f"  - Signing: {'self-signed / unverified' if cert.get('is_self_signed') else 'signed'} "
        f"certificate issued by '{cert.get('issuer', 'Unknown')}' "
        f"({cert.get('days_since_issued', 0)} days ago)."
    )
    if critical_perms:
        findings.append(f"  - Critical permissions: {', '.join(critical_perms)}.")
    if evidence.get("sms_filter"):
        findings.append("  - SMS interception (reads incoming messages, incl. OTPs).")
    if evidence.get("boot_filter"):
        findings.append("  - Auto-start on device boot.")
    if twin.get("matched_real_app") != "No match found":
        findings.append(
            f"  - Twin match against '{twin.get('matched_real_app')}' "
            f"(UI similarity {twin.get('twin_similarity', 0):.0f}%, tamper score "
            f"{twin.get('tamper_score', 0):.0f}/100)."
        )
    if injected:
        findings.append(f"  - Injected classes: {', '.join(injected[:5])}.")
    if c2:
        findings.append(f"  - C2 infrastructure: {', '.join(c2[:5])}.")
    if evidence.get("vt"):
        vt = evidence["vt"]
        findings.append(
            f"  - VirusTotal: {vt.get('malicious_count', 0)}/{vt.get('total_engines', 0)} "
            f"engines flagged the file."
        )
    if not findings[1:]:
        findings.append("  - No elevated risk indicators observed.")

    mitre_lines = "\n".join(
        f"  - {t['id']} {t['name']} ({t['tactic']})"
        for t in techniques
    ) or "  - None"

    steps = "\n".join(f"  {i + 1}. {s}" for i, s in enumerate(_attack_steps(evidence)))
    actions = "\n".join(f"  {i + 1}. {a}" for i, a in enumerate(_recommended_actions(evidence)))

    return f"""EXECUTIVE SUMMARY
The application '{pkg}' was classified as {risk} risk by the BankShield risk engine
({evidence.get("score_label", "model confidence")} {score_text}). {_risk_description(risk)}

THREAT CLASSIFICATION
Risk level: {risk} ({evidence.get("score_label", "model confidence")} {score_text}).
{_risk_description(risk)}

KEY TECHNICAL FINDINGS
{chr(10).join(findings)}

TOP MODEL RISK FACTORS
{factor_lines}

HOW THE ATTACK WORKS
{steps}

MITRE ATT&CK TECHNIQUES
{mitre_lines}

RECOMMENDED ACTIONS
{actions}

CERT-IN REPORTING NOTE
{_cert_in_note(evidence)}
"""


async def run_stage7_genai(
    analysis: dict,
    *,
    use_llm: bool | None = None,
    base_url: str | None = None,
    model: str | None = None,
    timeout: int | None = None,
) -> dict:
    """Stage 7 entry point used by the pipeline worker.

    Always returns a ``COMPLETED`` Stage 7 result: the narrative text is
    generated by Ollama when ``use_llm`` is enabled and reachable, and by
    the deterministic template otherwise. ``method`` and (when applicable)
    ``fallback_reason`` disclose which path was taken.
    """
    if use_llm is None:
        from backend.config import settings

        use_llm = settings.enable_genai
        base_url = base_url or settings.ollama_base_url
        model = model or settings.ollama_model
        timeout = timeout or settings.ollama_timeout_seconds

    started = time.monotonic()

    evidence = build_evidence(analysis)
    techniques = map_techniques(
        analysis.get("static") or {},
        analysis.get("twin") or {},
        analysis.get("dynamic"),
    )

    output = {
        "stage": "GENAI_NARRATIVE",
        "status": "COMPLETED",
        "method": "template",
        "model_used": None,
        "mitre_techniques": techniques,
    }

    if use_llm:
        client = OllamaClient(
            base_url=base_url or "http://localhost:11434",
            model=model or "mistral",
            timeout=timeout or 30,
        )
        try:
            if await client.health_check():
                prompt = build_narrative_prompt(evidence, techniques)
                text = await client.generate(prompt, SYSTEM_PROMPT)
                output["method"] = "ollama"
                output["model_used"] = client.model
                output["narrative"] = text
            else:
                output["fallback_reason"] = "ollama_unreachable"
        except OllamaClientError as e:
            output["fallback_reason"] = f"ollama_error: {e}"
            logger.warning(f"Stage 7 (GENAI_NARRATIVE) fell back to template: {e}")
        except Exception as e:  # noqa: BLE001 - never fail a job over the LLM
            output["fallback_reason"] = f"ollama_error: {e}"
            logger.warning(f"Stage 7 (GENAI_NARRATIVE) fell back to template: {e}")

    if "narrative" not in output:
        output["narrative"] = build_template_narrative(evidence, techniques)

    output["generation_time_seconds"] = round(time.monotonic() - started, 3)
    return output
