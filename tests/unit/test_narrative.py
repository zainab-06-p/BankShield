import pytest

from pipeline.stage7_genai import narrative


def _critical_analysis() -> dict:
    """A realistic OTP-clone analysis bundle (Stages 1–6 shapes)."""
    return {
        "intake": {
            "file_name": "com.boi.mobile.ota.apk",
            "sha256": "a" * 64,
        },
        "static": {
            "manifest": {
                "package_name": "com.boi.mobile.ota",
                "intent_filters": ["android.intent.action.SMS_RECEIVED"],
                "exported_components": [],
            },
            "permissions": {
                "CRITICAL": [
                    "android.permission.READ_SMS",
                    "android.permission.SYSTEM_ALERT_WINDOW",
                ],
                "HIGH": ["android.permission.SEND_SMS"],
                "MEDIUM": [],
                "LOW": ["android.permission.INTERNET"],
            },
            "certificate": {
                "is_self_signed": True,
                "issuer": "CN=Attacker",
                "days_since_issued": 12,
                "validity_days": 365,
                "known_malicious_cert": False,
            },
        },
        "twin": {
            "status": "MATCHED",
            "matched_real_app": "Bank of India Mobile Banking (com.boi.mobile)",
            "twin_similarity_score": 94.2,
            "tamper_risk_score": 91.0,
            "injected_classes": ["SmsInterceptor", "DexLoadHelper"],
            "c2_servers": ["c2.evil-malaysia.net:443"],
            "levels": {"L4": {"classification": "CONFIRMED_VISUAL_CLONE"}},
        },
        "vt": {
            "status": "COMPLETED",
            "malicious_count": 8,
            "total_engines": 62,
            "detection_ratio": 0.129,
            "threat_label": "Trojan.Banking.OTP",
        },
        "features": {"status": "COMPLETED", "total_features": 52, "feature_vector": [0.0] * 52},
        "ml": {
            "status": "COMPLETED",
            "risk_class": "CRITICAL",
            "confidence": 0.9831,
            "probabilities": {"LOW": 0.0, "MEDIUM": 0.0, "HIGH": 0.02, "CRITICAL": 0.98},
            "explanation": {
                "top_features": [
                    {"feature": "perm_read_sms", "contribution": 0.4812},
                    {"feature": "twin_c2_servers", "contribution": 0.2011},
                    {"feature": "str_otp_regex", "contribution": 0.1033},
                ],
            },
        },
    }


def test_humanize_feature():
    assert narrative.humanize_feature("perm_read_sms") == "Permission: read SMS"
    assert narrative.humanize_feature("dyn_data_sent_kb") == "Dynamic behavior: data sent KB"
    assert narrative.humanize_feature("cert_is_debug") == "Certificate: is debug"


def test_build_evidence_extracts_facts():
    evidence = narrative.build_evidence(_critical_analysis())
    assert evidence["package_name"] == "com.boi.mobile.ota"
    assert evidence["risk_class"] == "CRITICAL"
    assert evidence["confidence"] == 0.9831
    assert evidence["sms_filter"] is True
    assert evidence["twin"]["visual_clone"] is True
    assert evidence["c2_servers"] == ["c2.evil-malaysia.net:443"]
    assert evidence["injected_classes"] == ["SmsInterceptor", "DexLoadHelper"]
    assert evidence["vt"]["malicious_count"] == 8
    labels = [f["label"] for f in evidence["top_factors"]]
    assert labels == ["Permission: read SMS", "App-twin: C2 servers", "Code/String: OTP regex"]


def test_build_evidence_tolerates_empty_analysis():
    evidence = narrative.build_evidence({})
    assert evidence["package_name"] == "Unknown"
    assert evidence["risk_class"] == "UNKNOWN"
    assert evidence["top_factors"] == []
    assert evidence["vt"] == {}
    assert evidence["dynamic"] is None


def test_template_narrative_has_expected_sections():
    analysis = _critical_analysis()
    evidence = narrative.build_evidence(analysis)
    techniques = narrative.map_techniques(analysis["static"], analysis["twin"])
    text = narrative.build_template_narrative(evidence, techniques)

    for header in (
        "EXECUTIVE SUMMARY", "THREAT CLASSIFICATION", "KEY TECHNICAL FINDINGS",
        "HOW THE ATTACK WORKS", "MITRE ATT&CK TECHNIQUES",
        "RECOMMENDED ACTIONS", "CERT-IN REPORTING NOTE",
    ):
        assert header in text, header
    assert "com.boi.mobile.ota" in text
    assert "CRITICAL" in text
    assert "T1412" in text       # Capture SMS
    assert "T1444" in text       # Masquerade
    assert "T1437" in text       # C2
    assert "c2.evil-malaysia.net" in text


def test_prompt_builder_cites_evidence():
    from pipeline.stage7_genai.prompt_builder import build_narrative_prompt

    analysis = _critical_analysis()
    techniques = narrative.map_techniques(analysis["static"], analysis["twin"])
    prompt = build_narrative_prompt(narrative.build_evidence(analysis), techniques)
    assert "com.boi.mobile.ota" in prompt
    assert "CRITICAL" in prompt
    assert "Permission: read SMS" in prompt
    assert "T1412" in prompt  # technique IDs are cited for the model
    assert "T1437" in prompt


@pytest.mark.asyncio
async def test_run_stage7_genai_defaults_to_template():
    result = await narrative.run_stage7_genai(_critical_analysis(), use_llm=False)
    assert result["stage"] == "GENAI_NARRATIVE"
    assert result["status"] == "COMPLETED"
    assert result["method"] == "template"
    assert result["model_used"] is None
    assert result["narrative"].startswith("EXECUTIVE SUMMARY")
    assert result["mitre_techniques"]
    assert result["generation_time_seconds"] >= 0
    assert "fallback_reason" not in result


@pytest.mark.asyncio
async def test_run_stage7_genai_falls_back_when_ollama_unreachable(monkeypatch):
    class FakeUnreachable:
        def __init__(self, **kwargs):
            pass

        async def health_check(self):
            return False

    monkeypatch.setattr(narrative, "OllamaClient", FakeUnreachable)
    result = await narrative.run_stage7_genai(
        _critical_analysis(), use_llm=True,
        base_url="http://localhost:11434", model="mistral", timeout=5,
    )
    assert result["method"] == "template"
    assert result["fallback_reason"] == "ollama_unreachable"
    assert result["narrative"].startswith("EXECUTIVE SUMMARY")


@pytest.mark.asyncio
async def test_run_stage7_genai_uses_ollama_when_reachable(monkeypatch):
    class FakeOllama:
        def __init__(self, base_url, model, timeout):
            self.model = model

        async def health_check(self):
            return True

        async def generate(self, prompt, system_prompt=""):
            return "FAKE LLM NARRATIVE"

    monkeypatch.setattr(narrative, "OllamaClient", FakeOllama)
    result = await narrative.run_stage7_genai(
        _critical_analysis(), use_llm=True,
        base_url="http://localhost:11434", model="mistral", timeout=5,
    )
    assert result["method"] == "ollama"
    assert result["model_used"] == "mistral"
    assert result["narrative"] == "FAKE LLM NARRATIVE"
    assert "fallback_reason" not in result
