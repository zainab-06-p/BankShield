# BankShield — Complete Dev Guide (Part 2: Intelligence, Reporting & Platform)

> **Continuation of** `bankshield_complete_dev_guide.md` — Covers Stages 5–9, Backend API, Frontend, Docker Deployment, Testing, and Security.

---

## 7. Stage 5 — Feature Extraction & Normalization

### 7.1 Purpose

Combines outputs from Stages 2, 3, and 4 into a single **52-dimensional numerical feature vector** that the ML models consume. Normalization ensures no feature dominates due to scale differences.

### 7.2 Feature Extractor (`pipeline/stage5_features/extractor.py`)

```python
import numpy as np
from typing import Optional

class FeatureExtractor:
    """
    Builds the unified BankShield feature vector from stage outputs.
    Output: numpy array of shape (52,) — one row per APK.
    """
    
    def extract(self,
                static: dict,
                twin: dict,
                dynamic: Optional[dict] = None) -> np.ndarray:
        
        perms = static.get("permissions", {})
        cert = static.get("certificate", {})
        manifest = static.get("manifest", {})
        strings = static.get("strings", {}).get("findings", {})
        
        features = [
            # ---- PERMISSION FEATURES (12) ----
            self._has_perm(perms, "READ_SMS"),
            self._has_perm(perms, "RECEIVE_SMS"),
            self._has_perm(perms, "SEND_SMS"),
            self._has_perm(perms, "BIND_ACCESSIBILITY_SERVICE"),
            self._has_perm(perms, "BIND_DEVICE_ADMIN"),
            self._has_perm(perms, "SYSTEM_ALERT_WINDOW"),
            self._has_perm(perms, "RECORD_AUDIO"),
            self._has_perm(perms, "READ_CONTACTS"),
            self._has_perm(perms, "READ_CALL_LOG"),
            self._has_perm(perms, "CAMERA"),
            self._has_perm(perms, "GET_ACCOUNTS"),
            self._has_perm(perms, "RECEIVE_BOOT_COMPLETED"),
            
            # ---- CERTIFICATE FEATURES (5) ----
            int(cert.get("is_self_signed", True)),
            min(cert.get("validity_days", 0), 36500) / 36500,   # Normalized 0-1
            int(cert.get("is_debug_cert", False)),
            int(not cert.get("is_psb_cert", False)),            # Not a known PSB cert
            min(cert.get("days_since_issued", 0), 3650) / 3650, # Normalized
            
            # ---- MANIFEST FEATURES (8) ----
            min(len(manifest.get("exported_components", [])), 10) / 10,
            min(len([e for e in manifest.get("exported_components", []) 
                     if e["type"] == "receiver"]), 5) / 5,
            min(len([e for e in manifest.get("exported_components", []) 
                     if e["type"] == "service"]), 5) / 5,
            int(any("SMS_RECEIVED" in f for f in manifest.get("intent_filters", []))),
            int(any("BOOT_COMPLETED" in f for f in manifest.get("intent_filters", []))),
            int(manifest.get("application_flags", {}).get("allow_backup", False)),
            (manifest.get("min_sdk", 21) - 1) / 35,              # Normalized (API 1-36)
            (manifest.get("target_sdk", 33) - 1) / 35,
            
            # ---- STRING / CODE FEATURES (8) ----
            min(len(strings.get("ip_address", [])), 10) / 10,
            min(len(strings.get("url_http", [])), 20) / 20,
            int(len(strings.get("otp_regex", [])) > 0),
            min(len(strings.get("banking_keywords", [])), 20) / 20,
            min(len(strings.get("suspicious_commands", [])), 5) / 5,
            int(len(strings.get("base64_payload", [])) > 0),
            int(static.get("strings", {}).get("has_suspicious_urls", False)),
            int(static.get("strings", {}).get("has_ip_addresses", False)),
            
            # ---- APP TWIN FEATURES (7) ----
            int(twin.get("status") == "MATCH_FOUND"),
            twin.get("twin_similarity_score", 0) / 100,
            twin.get("levels", {}).get("L1", {}).get("score_contribution", 0) / 35,
            twin.get("levels", {}).get("L2", {}).get("critical_permissions_injected", 0) / 5,
            min(len(twin.get("injected_classes", [])), 10) / 10,
            min(len(twin.get("c2_servers", [])), 5) / 5,
            int(twin.get("levels", {}).get("L4", {}).get("classification") == "CONFIRMED_VISUAL_CLONE"),
            
            # ---- DYNAMIC FEATURES (12) — zeros if dynamic disabled ----
            self._dyn(dynamic, "network_calls_count"),
            self._dyn(dynamic, "c2_connections_count"),
            self._dyn(dynamic, "data_exfiltrated"),
            self._dyn(dynamic, "overlay_detected"),
            self._dyn(dynamic, "otp_theft_api_calls"),
            self._dyn(dynamic, "imsi_theft_detected"),
            self._dyn(dynamic, "clipboard_sniff"),
            self._dyn(dynamic, "shell_execution"),
            self._dyn(dynamic, "dynamic_code_loading"),
            self._dyn(dynamic, "audio_recording"),
            self._dyn(dynamic, "foreign_ip_connections"),
            self._dyn(dynamic, "data_sent_total_kb"),
        ]
        
        return np.array(features, dtype=np.float32)
    
    def _has_perm(self, perms: dict, perm_suffix: str) -> int:
        all_perms = (
            perms.get("CRITICAL", []) + perms.get("HIGH", []) +
            perms.get("MEDIUM", []) + perms.get("LOW", [])
        )
        return int(any(perm_suffix in p for p in all_perms))
    
    def _dyn(self, dynamic: Optional[dict], key: str) -> float:
        """Safely extract dynamic feature, returning 0.0 if unavailable."""
        if not dynamic:
            return 0.0
        
        val = dynamic.get(key, 0)
        
        # Normalize known continuous features
        normalizers = {
            "network_calls_count": 50,
            "c2_connections_count": 10,
            "foreign_ip_connections": 10,
            "data_sent_total_kb": 1000,
            "otp_theft_api_calls": 5,
        }
        
        if key in normalizers:
            return min(float(val), normalizers[key]) / normalizers[key]
        
        return float(bool(val))
```

### 7.3 Feature Validation

```python
def validate_feature_vector(vec: np.ndarray) -> bool:
    """Ensure all features are in [0, 1] and no NaN/Inf values."""
    assert vec.shape == (52,), f"Expected 52 features, got {vec.shape}"
    assert not np.any(np.isnan(vec)), "NaN detected in feature vector"
    assert not np.any(np.isinf(vec)), "Inf detected in feature vector"
    assert np.all((vec >= 0) & (vec <= 1.01)), f"Feature out of range: {vec[vec > 1.01]}"
    return True
```

---

## 8. Stage 6 — ML Scoring Engine

### 8.1 Predictor (`pipeline/stage6_ml/predictor.py`)

```python
import joblib
import numpy as np
from pathlib import Path

MODEL_DIR = Path(__file__).parent / "models"

class MLPredictor:
    """
    Loads the trained Random Forest + XGBoost stacked ensemble
    and produces a risk probability for a feature vector.
    """
    
    def __init__(self):
        self.rf = joblib.load(MODEL_DIR / "rf_v1.2.pkl")
        self.xgb = joblib.load(MODEL_DIR / "xgb_v1.2.pkl")
        self.meta = joblib.load(MODEL_DIR / "meta_learner_v1.2.pkl")
    
    def predict(self, feature_vector: np.ndarray) -> dict:
        """
        Returns probability score and classification.
        feature_vector: numpy array of shape (52,)
        """
        X = feature_vector.reshape(1, -1)
        
        # Base model probabilities
        rf_prob = self.rf.predict_proba(X)[0, 1]      # P(malicious)
        xgb_prob = self.xgb.predict_proba(X)[0, 1]
        
        # Meta-learner stacking
        meta_input = np.array([[rf_prob, xgb_prob]])
        final_prob = self.meta.predict_proba(meta_input)[0, 1]
        
        # Convert to 0-100 risk score
        risk_score = round(final_prob * 100, 1)
        
        return {
            "ml_risk_probability": round(final_prob, 4),
            "ml_risk_score": risk_score,
            "rf_probability": round(rf_prob, 4),
            "xgb_probability": round(xgb_prob, 4),
            "classification": self._classify(risk_score),
            "model_version": "v1.2",
        }
    
    def _classify(self, score: float) -> str:
        if score >= 85:
            return "CRITICAL"
        elif score >= 65:
            return "HIGH"
        elif score >= 40:
            return "MEDIUM"
        return "LOW"
```

### 8.2 SHAP Explainer (`pipeline/stage6_ml/explainer.py`)

```python
import shap
import numpy as np
import joblib
from pathlib import Path

FEATURE_NAMES = [
    "perm_read_sms", "perm_receive_sms", "perm_send_sms",
    "perm_accessibility", "perm_device_admin", "perm_system_alert",
    "perm_record_audio", "perm_read_contacts", "perm_read_call_log",
    "perm_camera", "perm_get_accounts", "perm_boot_completed",
    "cert_self_signed", "cert_validity_days", "cert_is_debug",
    "cert_not_psb", "cert_days_since_issued",
    "manifest_exported_count", "manifest_exported_receivers",
    "manifest_exported_services", "manifest_sms_filter",
    "manifest_boot_filter", "manifest_allow_backup",
    "manifest_min_sdk", "manifest_target_sdk",
    "str_ip_count", "str_url_count", "str_otp_regex",
    "str_banking_keywords", "str_suspicious_cmds",
    "str_base64_payload", "str_suspicious_urls", "str_has_ips",
    "twin_matched", "twin_ui_similarity", "twin_cert_score",
    "twin_perm_delta", "twin_injected_classes", "twin_c2_servers",
    "twin_visual_clone",
    "dyn_network_calls", "dyn_c2_count", "dyn_data_exfiltrated",
    "dyn_overlay", "dyn_otp_apis", "dyn_imsi_theft",
    "dyn_clipboard", "dyn_shell_exec", "dyn_dex_load",
    "dyn_audio_recording", "dyn_foreign_ips", "dyn_data_sent_kb"
]

class SHAPExplainer:
    """
    Generates SHAP values to explain WHY the model flagged an APK.
    These feed into the GenAI narrative generation.
    """
    
    def __init__(self):
        rf = joblib.load(Path(__file__).parent / "models" / "rf_v1.2.pkl")
        self.explainer = shap.TreeExplainer(rf)
    
    def explain(self, feature_vector: np.ndarray) -> dict:
        """
        Returns top factors driving the risk score, with human-readable labels.
        """
        X = feature_vector.reshape(1, -1)
        shap_values = self.explainer.shap_values(X)
        
        # shap_values[1] = SHAP values for class=1 (malicious)
        malicious_shap = shap_values[1][0]
        
        # Pair feature names with SHAP values
        pairs = list(zip(FEATURE_NAMES, malicious_shap))
        
        # Sort by absolute contribution
        pairs.sort(key=lambda x: abs(x[1]), reverse=True)
        
        # Return top 10 contributing features
        top_factors = [
            {
                "feature": name,
                "shap_value": round(float(val), 4),
                "direction": "increases_risk" if val > 0 else "decreases_risk",
                "magnitude": abs(round(float(val), 4)),
            }
            for name, val in pairs[:10]
        ]
        
        return {
            "top_risk_factors": top_factors,
            "base_value": round(float(self.explainer.expected_value[1]), 4),
        }
```

### 8.3 Stage 6 Output Schema

```json
{
  "stage": "ML_SCORING",
  "status": "COMPLETED",
  "ml_risk_probability": 0.9123,
  "ml_risk_score": 91.2,
  "rf_probability": 0.8960,
  "xgb_probability": 0.9298,
  "classification": "CRITICAL",
  "model_version": "v1.2",
  "shap_explanation": {
    "top_risk_factors": [
      {"feature": "twin_visual_clone", "shap_value": 0.2841, "direction": "increases_risk"},
      {"feature": "perm_read_sms", "shap_value": 0.2312, "direction": "increases_risk"},
      {"feature": "cert_self_signed", "shap_value": 0.1987, "direction": "increases_risk"},
      {"feature": "twin_injected_classes", "shap_value": 0.1654, "direction": "increases_risk"},
      {"feature": "dyn_c2_count", "shap_value": 0.1431, "direction": "increases_risk"}
    ]
  }
}
```

---

## 9. Stage 7 — GenAI Narrative Layer

### 9.1 Purpose

Transform the structured JSON analysis output into a plain-English threat narrative readable by a bank security officer with no technical background. Also produces formal MITRE ATT&CK technique mappings.

### 9.2 Ollama Client (`pipeline/stage7_genai/ollama_client.py`)

```python
import httpx
import json
from loguru import loggera

class OllamaClient:
    """Wrapper around locally-running Ollama REST API."""
    
    def __init__(self, base_url: str, model: str, timeout: int = 120):
        self.base_url = base_url.rstrip("/")
        self.model = model
        self.timeout = timeout
    
    async def generate(self, prompt: str, system_prompt: str = "") -> str:
        """Send a prompt to Ollama and return the generated text."""
        payload = {
            "model": self.model,
            "prompt": prompt,
            "system": system_prompt,
            "stream": False,
            "options": {
                "temperature": 0.2,      # Low temperature for factual, consistent output
                "top_p": 0.9,
                "num_predict": 800,      # Max tokens in response
            }
        }
        
        async with httpx.AsyncClient(timeout=self.timeout) as client:
            response = await client.post(
                f"{self.base_url}/api/generate",
                json=payload
            )
            response.raise_for_status()
            result = response.json()
            return result.get("response", "").strip()
    
    async def health_check(self) -> bool:
        """Check if Ollama is running and the model is loaded."""
        try:
            async with httpx.AsyncClient(timeout=5) as client:
                r = await client.get(f"{self.base_url}/api/tags")
                models = [m["name"] for m in r.json().get("models", [])]
                return self.model in models or any(self.model in m for m in models)
        except Exception:
            return False
```

### 9.3 Prompt Builder (`pipeline/stage7_genai/prompt_builder.py`)

```python
SYSTEM_PROMPT = """
You are a cybersecurity analyst specializing in mobile banking fraud for Indian banks.
You write threat analysis reports for bank security officers who are NOT technical experts.
Use clear, non-jargon language. Be specific — always cite the actual class names, 
IP addresses, and permissions found. Be factual and do not speculate beyond the evidence.
Write in a structured format with an Executive Summary, Key Findings, and Recommended Actions.
"""

def build_narrative_prompt(analysis_bundle: dict) -> str:
    """
    Construct a detailed, structured prompt from all stage outputs.
    The more specific the prompt, the more accurate the narrative.
    """
    
    static = analysis_bundle.get("static", {})
    twin = analysis_bundle.get("twin", {})
    dynamic = analysis_bundle.get("dynamic", {})
    ml = analysis_bundle.get("ml", {})
    shap = ml.get("shap_explanation", {})
    
    # Extract key facts for the prompt
    pkg = static.get("manifest", {}).get("package_name", "Unknown")
    cert_info = static.get("certificate", {})
    injected = twin.get("injected_classes", [])
    c2_servers = twin.get("c2_servers", [])
    perms_critical = static.get("permissions", {}).get("CRITICAL", [])
    risk_score = ml.get("ml_risk_score", 0)
    classification = ml.get("classification", "UNKNOWN")
    top_factors = shap.get("top_risk_factors", [])
    
    matched_app = twin.get("matched_real_app", "No match found")
    ui_similarity = twin.get("twin_similarity_score", 0)
    
    dynamic_facts = ""
    if dynamic and dynamic.get("status") == "COMPLETED":
        dynamic_facts = f"""
Dynamic Sandbox Execution Findings:
- Overlay attack detected: {dynamic.get('overlay_detected', False)}
- Data exfiltration confirmed: {dynamic.get('data_exfiltrated', False)}
- C2 connections made during execution: {json.dumps(dynamic.get('c2_connections', []), indent=2)}
- Behavioral timeline: {json.dumps(dynamic.get('behavioral_timeline', [])[:5], indent=2)}
"""
    
    prompt = f"""
Analyze the following Android APK threat intelligence data and write a complete threat report.

=== ANALYSIS SUMMARY ===
APK Package Name: {pkg}
Risk Score: {risk_score}/100 ({classification})
Matched Real PSB App: {matched_app}
UI Similarity to Real App: {ui_similarity}%

=== CERTIFICATE FINDINGS ===
Self-signed certificate: {cert_info.get('is_self_signed', 'Unknown')}
Certificate issuer: {cert_info.get('issuer', 'Unknown')}
Days since certificate was created: {cert_info.get('days_since_issued', 'Unknown')}
Certificate known as malicious: {cert_info.get('known_malicious_cert', False)}

=== INJECTED MALICIOUS CODE ===
Injected classes found: {', '.join(injected) if injected else 'None detected'}
Critical permissions added to clone: {', '.join(perms_critical) if perms_critical else 'None'}

=== COMMAND AND CONTROL (C2) ===
C2 servers identified: {', '.join(c2_servers) if c2_servers else 'None confirmed'}

{dynamic_facts}

=== TOP RISK FACTORS (from AI model) ===
{chr(10).join([f"- {f['feature']}: contributes {f['shap_value']} to risk score" for f in top_factors[:5]])}

Write the threat report with these sections:
1. EXECUTIVE SUMMARY (2-3 sentences for a bank manager — no jargon)
2. THREAT CLASSIFICATION (state the attack type and severity clearly)
3. KEY TECHNICAL FINDINGS (bullet points, cite specific class names and IPs)
4. HOW THE ATTACK WORKS (step-by-step in plain English: how a victim gets infected and what happens)
5. MITRE ATT&CK TECHNIQUES (list applicable technique IDs and names)
6. IMMEDIATE RECOMMENDED ACTIONS (numbered list for the bank security team)
7. CERT-In REPORTING NOTE (one line: should this be reported to CERT-In? Y/N and why)
"""
    return prompt
```

### 9.4 MITRE ATT&CK Mapper (`pipeline/stage7_genai/mitre_mapper.py`)

```python
# Maps detected behaviors to MITRE ATT&CK for Mobile technique IDs
BEHAVIOR_TO_TECHNIQUE = {
    "READ_SMS": {
        "id": "T1412",
        "name": "Capture SMS Messages",
        "tactic": "Collection",
        "description": "Adversary intercepts SMS messages to steal OTPs"
    },
    "BIND_ACCESSIBILITY_SERVICE": {
        "id": "T1417",
        "name": "Input Capture",
        "tactic": "Collection",
        "description": "Adversary uses Accessibility Service to capture keystrokes and screen content"
    },
    "SYSTEM_ALERT_WINDOW": {
        "id": "T1416",
        "name": "Input Prompt",
        "tactic": "Credential Access",
        "description": "Adversary draws overlay window to phish credentials"
    },
    "BIND_DEVICE_ADMIN": {
        "id": "T1398",
        "name": "Boot or Logon Autostart Execution",
        "tactic": "Persistence",
        "description": "Adversary gains device administrator privileges for persistence"
    },
    "DexClassLoader": {
        "id": "T1407",
        "name": "Download New Code at Runtime",
        "tactic": "Defense Evasion",
        "description": "Adversary downloads and executes additional malicious code"
    },
    "RECORD_AUDIO": {
        "id": "T1429",
        "name": "Capture Audio",
        "tactic": "Collection",
        "description": "Adversary records audio via the device microphone"
    },
    "GET_ACCOUNTS": {
        "id": "T1414",
        "name": "Capture Clipboard Data",
        "tactic": "Credential Access",
        "description": "Adversary access stored account credentials"
    },
    "C2_CONNECTION": {
        "id": "T1437",
        "name": "Application Layer Protocol",
        "tactic": "Command and Control",
        "description": "Adversary uses HTTP for C2 communication to evade detection"
    },
    "SELF_SIGNED_CERT": {
        "id": "T1444",
        "name": "Masquerade as Legitimate Application",
        "tactic": "Defense Evasion",
        "description": "App impersonates a legitimate bank application"
    },
}

def map_techniques(static: dict, twin: dict, dynamic: dict) -> list[dict]:
    """Map detected behaviors to MITRE ATT&CK Mobile techniques."""
    detected = []
    seen_ids = set()
    
    # Check permissions
    all_perms = (
        static.get("permissions", {}).get("CRITICAL", []) +
        static.get("permissions", {}).get("HIGH", [])
    )
    for perm in all_perms:
        perm_suffix = perm.split(".")[-1]
        if perm_suffix in BEHAVIOR_TO_TECHNIQUE:
            tech = BEHAVIOR_TO_TECHNIQUE[perm_suffix]
            if tech["id"] not in seen_ids:
                detected.append(tech)
                seen_ids.add(tech["id"])
    
    # Certificate spoofing
    if static.get("certificate", {}).get("is_self_signed"):
        tech = BEHAVIOR_TO_TECHNIQUE["SELF_SIGNED_CERT"]
        if tech["id"] not in seen_ids:
            detected.append(tech)
            seen_ids.add(tech["id"])
    
    # C2 connections
    if twin.get("c2_servers") or (dynamic and dynamic.get("c2_connections")):
        tech = BEHAVIOR_TO_TECHNIQUE["C2_CONNECTION"]
        if tech["id"] not in seen_ids:
            detected.append(tech)
            seen_ids.add(tech["id"])
    
    return detected
```

### 9.5 Stage 7 Output Schema

```json
{
  "stage": "GENAI_NARRATIVE",
  "status": "COMPLETED",
  "model_used": "mistral",
  "narrative": "EXECUTIVE SUMMARY\nThis APK is a fraudulent clone of the Bank of India Mobile Banking application, designed to steal one-time passwords (OTPs) from customers. It has been confirmed as a Critical threat with a risk score of 91/100...",
  "mitre_techniques": [
    {"id": "T1412", "name": "Capture SMS Messages", "tactic": "Collection"},
    {"id": "T1444", "name": "Masquerade as Legitimate Application", "tactic": "Defense Evasion"},
    {"id": "T1437", "name": "Application Layer Protocol", "tactic": "Command and Control"}
  ],
  "generation_time_seconds": 8.4
}
```

---

## 10. Stage 8 — Knowledge Graph (Neo4j)

### 10.1 Graph Schema

The Neo4j graph connects APKs, certificates, C2 servers, campaigns, and analyst observations.

```
Node Types:
  (:APK)          — each analyzed APK file
  (:Certificate)  — signing certificate (links multiple APKs signed by same key)
  (:C2Server)     — C2 IP or domain
  (:Campaign)     — named fraud campaign
  (:Bank)         — target PSB bank

Relationship Types:
  (APK)-[:SIGNED_WITH]->(Certificate)
  (APK)-[:CONNECTS_TO]->(C2Server)
  (APK)-[:PART_OF]->(Campaign)
  (APK)-[:CLONES]->(Bank)
  (Certificate)-[:USED_IN]->(Campaign)
  (C2Server)-[:USED_IN]->(Campaign)
```

### 10.2 Neo4j Client (`pipeline/stage8_graph/neo4j_client.py`)

```python
from neo4j import AsyncGraphDatabase
from loguru import logger

class Neo4jClient:
    def __init__(self, uri: str, user: str, password: str):
        self.driver = AsyncGraphDatabase.driver(uri, auth=(user, password))
    
    async def close(self):
        await self.driver.close()
    
    async def run(self, query: str, **params) -> list[dict]:
        async with self.driver.session() as session:
            result = await session.run(query, **params)
            return [dict(record) for record in await result.data()]
    
    async def ensure_constraints(self):
        """Create uniqueness constraints on first run."""
        constraints = [
            "CREATE CONSTRAINT IF NOT EXISTS FOR (a:APK) REQUIRE a.sha256 IS UNIQUE",
            "CREATE CONSTRAINT IF NOT EXISTS FOR (c:Certificate) REQUIRE c.sha256_fingerprint IS UNIQUE",
            "CREATE CONSTRAINT IF NOT EXISTS FOR (s:C2Server) REQUIRE s.address IS UNIQUE",
            "CREATE CONSTRAINT IF NOT EXISTS FOR (b:Bank) REQUIRE b.package_name IS UNIQUE",
        ]
        for constraint in constraints:
            await self.run(constraint)
        logger.info("Neo4j constraints ensured")
```

### 10.3 Graph Writer (`pipeline/stage8_graph/graph_writer.py`)

```python
class GraphWriter:
    """Write analysis results into the Neo4j knowledge graph."""
    
    def __init__(self, client: Neo4jClient):
        self.client = client
    
    async def write_apk_node(self, analysis: dict) -> None:
        """Create or update an APK node with all analysis properties."""
        sha256 = analysis["intake"]["sha256"]
        risk_score = analysis["ml"]["ml_risk_score"]
        classification = analysis["ml"]["classification"]
        
        await self.client.run("""
            MERGE (a:APK {sha256: $sha256})
            SET a.md5 = $md5,
                a.sha1 = $sha1,
                a.file_name = $file_name,
                a.package_name = $package_name,
                a.risk_score = $risk_score,
                a.classification = $classification,
                a.analysis_date = datetime(),
                a.mitre_techniques = $mitre_techniques,
                a.narrative_summary = $narrative_summary
        """,
            sha256=sha256,
            md5=analysis["intake"]["md5"],
            sha1=analysis["intake"]["sha1"],
            file_name=analysis["intake"]["file_name"],
            package_name=analysis["static"]["manifest"]["package_name"],
            risk_score=risk_score,
            classification=classification,
            mitre_techniques=[t["id"] for t in analysis["genai"]["mitre_techniques"]],
            narrative_summary=analysis["genai"]["narrative"][:500],
        )
    
    async def write_certificate_relationship(self, analysis: dict) -> None:
        cert_fp = analysis["static"]["certificate"]["sha256_fingerprint"]
        sha256 = analysis["intake"]["sha256"]
        
        await self.client.run("""
            MERGE (c:Certificate {sha256_fingerprint: $cert_fp})
            SET c.issuer = $issuer,
                c.is_self_signed = $is_self_signed,
                c.days_since_issued = $days_since_issued
            WITH c
            MATCH (a:APK {sha256: $sha256})
            MERGE (a)-[:SIGNED_WITH]->(c)
        """,
            cert_fp=cert_fp,
            issuer=analysis["static"]["certificate"].get("issuer", "Unknown"),
            is_self_signed=analysis["static"]["certificate"].get("is_self_signed", True),
            days_since_issued=analysis["static"]["certificate"].get("days_since_issued", 0),
            sha256=sha256,
        )
    
    async def write_c2_relationships(self, analysis: dict) -> None:
        sha256 = analysis["intake"]["sha256"]
        c2_servers = analysis["twin"].get("c2_servers", [])
        
        for c2 in c2_servers:
            await self.client.run("""
                MERGE (s:C2Server {address: $address})
                WITH s
                MATCH (a:APK {sha256: $sha256})
                MERGE (a)-[:CONNECTS_TO]->(s)
            """, address=c2, sha256=sha256)
    
    async def write_bank_cloning_relationship(self, analysis: dict) -> None:
        twin = analysis.get("twin", {})
        if twin.get("status") != "MATCH_FOUND":
            return
        
        sha256 = analysis["intake"]["sha256"]
        matched_pkg = twin.get("matched_real_app", "").split(" ")[0]
        
        await self.client.run("""
            MERGE (b:Bank {package_name: $pkg_name})
            WITH b
            MATCH (a:APK {sha256: $sha256})
            MERGE (a)-[:CLONES {
                similarity_score: $similarity,
                injected_classes: $injected
            }]->(b)
        """,
            pkg_name=matched_pkg,
            sha256=sha256,
            similarity=twin.get("twin_similarity_score", 0),
            injected=twin.get("injected_classes", []),
        )
    
    async def detect_campaigns(self, sha256: str) -> list[dict]:
        """
        Check if this APK's certificate or C2 server is linked to existing APKs.
        If so, they're likely part of the same campaign.
        Returns linked APKs.
        """
        linked = await self.client.run("""
            MATCH (a:APK {sha256: $sha256})-[:SIGNED_WITH]->(c:Certificate)
                  <-[:SIGNED_WITH]-(other:APK)
            WHERE other.sha256 <> $sha256
            RETURN other.sha256 AS sha256, other.risk_score AS risk_score,
                   other.analysis_date AS date, 'shared_certificate' AS link_type
            UNION
            MATCH (a:APK {sha256: $sha256})-[:CONNECTS_TO]->(s:C2Server)
                  <-[:CONNECTS_TO]-(other:APK)
            WHERE other.sha256 <> $sha256
            RETURN other.sha256 AS sha256, other.risk_score AS risk_score,
                   other.analysis_date AS date, 'shared_c2' AS link_type
        """, sha256=sha256)
        
        return linked
```

### 10.4 Stage 8 Output Schema

```json
{
  "stage": "KNOWLEDGE_GRAPH",
  "status": "COMPLETED",
  "nodes_created": ["APK", "Certificate", "C2Server"],
  "relationships_created": ["SIGNED_WITH", "CONNECTS_TO", "CLONES"],
  "campaign_linkages": [
    {
      "sha256": "abc123...",
      "risk_score": 87.3,
      "date": "2024-11-28T09:12:00",
      "link_type": "shared_certificate",
      "campaign_name": "BoI_Clone_Nov2024"
    },
    {
      "sha256": "def456...",
      "risk_score": 79.1,
      "date": "2024-11-30T14:22:00",
      "link_type": "shared_c2"
    }
  ],
  "total_linked_apks": 7
}
```

---

## 11. Stage 9 — Report Generation

### 11.1 PDF Generator (`pipeline/stage9_report/pdf_generator.py`)

```python
from reportlab.lib.pagesizes import A4
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import cm
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
    HRFlowable, Image, PageBreak
)
from reportlab.lib.colors import HexColor
import datetime
import io

# BankShield color palette
COLOR_CRITICAL = HexColor("#DC2626")
COLOR_HIGH = HexColor("#EA580C")
COLOR_MEDIUM = HexColor("#D97706")
COLOR_LOW = HexColor("#16A34A")
COLOR_PRIMARY = HexColor("#1E3A8A")
COLOR_BG = HexColor("#F8FAFC")

class ThreatReportPDF:
    
    def generate(self, analysis: dict, output_path: str) -> str:
        """Generate a complete PDF threat intelligence report."""
        
        doc = SimpleDocTemplate(
            output_path,
            pagesize=A4,
            rightMargin=2*cm, leftMargin=2*cm,
            topMargin=2.5*cm, bottomMargin=2*cm,
        )
        
        story = []
        styles = self._build_styles()
        
        # Cover page
        story += self._build_cover(analysis, styles)
        story.append(PageBreak())
        
        # Section 1: Executive Summary
        story += self._build_executive_summary(analysis, styles)
        
        # Section 2: Risk Score Dashboard
        story += self._build_risk_dashboard(analysis, styles)
        
        # Section 3: Certificate Analysis
        story += self._build_certificate_section(analysis, styles)
        
        # Section 4: App Twin Analysis
        story += self._build_twin_section(analysis, styles)
        
        # Section 5: Permission Analysis
        story += self._build_permissions_section(analysis, styles)
        
        # Section 6: Dynamic Behavior
        if analysis.get("dynamic", {}).get("status") == "COMPLETED":
            story += self._build_dynamic_section(analysis, styles)
        
        # Section 7: IOC Table
        story += self._build_ioc_section(analysis, styles)
        
        # Section 8: MITRE ATT&CK
        story += self._build_mitre_section(analysis, styles)
        
        # Section 9: Knowledge Graph Linkages
        story += self._build_graph_section(analysis, styles)
        
        # Section 10: AI Narrative
        story += self._build_narrative_section(analysis, styles)
        
        # Section 11: Recommended Actions
        story += self._build_recommendations(analysis, styles)
        
        # Footer: Classification + CERT-In notice
        story += self._build_footer(analysis, styles)
        
        doc.build(story)
        return output_path
    
    def _build_styles(self) -> dict:
        ss = getSampleStyleSheet()
        return {
            "title": ParagraphStyle("Title", 
                fontSize=24, textColor=COLOR_PRIMARY,
                spaceAfter=12, fontName="Helvetica-Bold"),
            "h1": ParagraphStyle("H1",
                fontSize=16, textColor=COLOR_PRIMARY,
                spaceBefore=18, spaceAfter=8, fontName="Helvetica-Bold"),
            "h2": ParagraphStyle("H2",
                fontSize=13, textColor=COLOR_PRIMARY,
                spaceBefore=12, spaceAfter=6, fontName="Helvetica-Bold"),
            "body": ss["Normal"],
            "code": ParagraphStyle("Code",
                fontName="Courier", fontSize=9,
                backColor=HexColor("#F1F5F9"), leftIndent=12),
            "critical": ParagraphStyle("Critical",
                textColor=COLOR_CRITICAL, fontName="Helvetica-Bold", fontSize=12),
        }
    
    def _build_cover(self, analysis: dict, styles: dict) -> list:
        ml = analysis.get("ml", {})
        score = ml.get("ml_risk_score", 0)
        classification = ml.get("classification", "UNKNOWN")
        
        color_map = {
            "CRITICAL": COLOR_CRITICAL, "HIGH": COLOR_HIGH,
            "MEDIUM": COLOR_MEDIUM, "LOW": COLOR_LOW
        }
        risk_color = color_map.get(classification, COLOR_CRITICAL)
        
        elements = [
            Spacer(1, 1*cm),
            Paragraph("🛡 BankShield", styles["title"]),
            Paragraph("APK Threat Intelligence Report", ParagraphStyle(
                "Subtitle", fontSize=16, textColor=HexColor("#64748B"),
                spaceAfter=24, fontName="Helvetica"
            )),
            HRFlowable(width="100%", thickness=2, color=COLOR_PRIMARY, spaceAfter=24),
            
            # Risk Score Box
            Table([[
                Paragraph(f"RISK SCORE", ParagraphStyle("Label", 
                    fontSize=10, textColor=HexColor("#94A3B8"), fontName="Helvetica")),
                Paragraph(f"{score}/100 — {classification}", ParagraphStyle("Score",
                    fontSize=28, textColor=risk_color, fontName="Helvetica-Bold")),
            ]], colWidths=["30%", "70%"]),
            
            Spacer(1, 0.5*cm),
            
            # File Info Table
            Table([
                ["File Name", analysis["intake"]["file_name"]],
                ["SHA-256", analysis["intake"]["sha256"]],
                ["Package", analysis["static"]["manifest"]["package_name"]],
                ["Analysis Date", datetime.datetime.utcnow().strftime("%B %d, %Y %H:%M UTC")],
                ["Report ID", analysis.get("job_id", "N/A")],
            ], colWidths=["30%", "70%"], style=TableStyle([
                ("FONTNAME", (0, 0), (-1, -1), "Helvetica"),
                ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
                ("TEXTCOLOR", (0, 0), (0, -1), COLOR_PRIMARY),
                ("FONTSIZE", (0, 0), (-1, -1), 10),
                ("ROWBACKGROUNDS", (0, 0), (-1, -1), [COLOR_BG, colors.white]),
                ("GRID", (0, 0), (-1, -1), 0.5, HexColor("#E2E8F0")),
                ("PADDING", (0, 0), (-1, -1), 8),
            ])),
            
            Spacer(1, 1*cm),
            Paragraph(
                "⚠️ CONFIDENTIAL — For authorized security personnel only. "
                "This report contains sensitive threat intelligence. "
                "Handle as per your organization's data classification policy.",
                ParagraphStyle("Warning", fontSize=9, textColor=HexColor("#94A3B8"),
                               borderColor=COLOR_MEDIUM, borderWidth=1,
                               borderPadding=6, fontName="Helvetica-Oblique")
            ),
        ]
        return elements
    
    def _build_ioc_section(self, analysis: dict, styles: dict) -> list:
        elements = [
            Paragraph("Indicators of Compromise (IOCs)", styles["h1"]),
            HRFlowable(width="100%", thickness=1, color=HexColor("#E2E8F0")),
            Spacer(1, 0.3*cm),
        ]
        
        iocs = []
        # Certificate
        cert_fp = analysis["static"]["certificate"].get("sha256_fingerprint", "")
        if cert_fp:
            iocs.append(["Certificate SHA-256", cert_fp, "Malicious Signing Cert"])
        
        # C2 servers
        for c2 in analysis.get("twin", {}).get("c2_servers", []):
            iocs.append(["IP/Domain", c2, "Confirmed C2 Server"])
        
        # Injected classes
        for cls in analysis.get("twin", {}).get("injected_classes", []):
            iocs.append(["Java Class", cls, "Injected Malicious Code"])
        
        # File hash
        iocs.append(["APK SHA-256", analysis["intake"]["sha256"], "Malicious APK File Hash"])
        
        if iocs:
            table_data = [["Type", "Indicator", "Description"]] + iocs
            elements.append(Table(table_data, colWidths=["20%", "50%", "30%"], style=TableStyle([
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("BACKGROUND", (0, 0), (-1, 0), COLOR_PRIMARY),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTSIZE", (0, 0), (-1, -1), 8),
                ("FONTNAME", (0, 1), (-1, -1), "Courier"),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, COLOR_BG]),
                ("GRID", (0, 0), (-1, -1), 0.5, HexColor("#E2E8F0")),
                ("PADDING", (0, 0), (-1, -1), 6),
                ("WORDWRAP", (1, 1), (1, -1), True),
            ])))
        
        elements.append(Spacer(1, 0.5*cm))
        return elements
```

### 11.2 IOC Exporter (`pipeline/stage9_report/ioc_exporter.py`)

```python
import json
import datetime
import uuid

class IOCExporter:
    """
    Export IOCs in multiple formats:
    - BankShield JSON (simple, for SIEM ingestion)
    - STIX 2.1 (standard cyber threat intelligence format)
    """
    
    def export_json(self, analysis: dict) -> str:
        """Simple JSON IOC bundle for SIEM integration."""
        iocs = {
            "report_id": analysis.get("job_id"),
            "generated_at": datetime.datetime.utcnow().isoformat() + "Z",
            "risk_score": analysis["ml"]["ml_risk_score"],
            "classification": analysis["ml"]["classification"],
            "file_hashes": {
                "md5": analysis["intake"]["md5"],
                "sha1": analysis["intake"]["sha1"],
                "sha256": analysis["intake"]["sha256"],
            },
            "malicious_ips": analysis.get("twin", {}).get("c2_servers", []),
            "malicious_domains": [
                e["url"] for e in
                analysis.get("twin", {}).get("levels", {}).get("L5", {}).get("injected_endpoints", [])
                if e.get("type") == "DOMAIN"
            ],
            "malicious_cert_fingerprints": [
                analysis["static"]["certificate"].get("sha256_fingerprint")
            ],
            "malicious_package_names": [
                analysis["static"]["manifest"]["package_name"]
            ],
            "mitre_techniques": [
                t["id"] for t in analysis.get("genai", {}).get("mitre_techniques", [])
            ],
        }
        return json.dumps(iocs, indent=2)
    
    def export_stix(self, analysis: dict) -> str:
        """STIX 2.1 bundle format for threat intelligence sharing."""
        bundle_id = f"bundle--{uuid.uuid4()}"
        now = datetime.datetime.utcnow().isoformat() + "Z"
        
        # Malware indicator
        malware = {
            "type": "malware",
            "spec_version": "2.1",
            "id": f"malware--{uuid.uuid4()}",
            "created": now,
            "modified": now,
            "name": f"BankingTrojan_{analysis['static']['manifest']['package_name']}",
            "malware_types": ["banking-trojan", "spyware"],
            "is_family": False,
            "description": analysis.get("genai", {}).get("narrative", "")[:300],
        }
        
        # File indicator
        file_indicator = {
            "type": "indicator",
            "spec_version": "2.1",
            "id": f"indicator--{uuid.uuid4()}",
            "created": now,
            "modified": now,
            "name": f"Malicious APK: {analysis['intake']['file_name']}",
            "indicator_types": ["malicious-activity"],
            "pattern": f"[file:hashes.'SHA-256' = '{analysis['intake']['sha256']}']",
            "pattern_type": "stix",
            "valid_from": now,
        }
        
        bundle = {
            "type": "bundle",
            "id": bundle_id,
            "objects": [malware, file_indicator]
        }
        
        # Add network indicators
        for c2 in analysis.get("twin", {}).get("c2_servers", []):
            bundle["objects"].append({
                "type": "indicator",
                "spec_version": "2.1",
                "id": f"indicator--{uuid.uuid4()}",
                "created": now,
                "modified": now,
                "name": f"C2 Server: {c2}",
                "indicator_types": ["malicious-activity"],
                "pattern": f"[network-traffic:dst_ref.type = 'ipv4-addr' AND network-traffic:dst_ref.value = '{c2}']",
                "pattern_type": "stix",
                "valid_from": now,
            })
        
        return json.dumps(bundle, indent=2)
```

---

## 12. Backend API (FastAPI)

### 12.1 Main Application (`backend/main.py`)

```python
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from contextlib import asynccontextmanager
from loguru import logger

from backend.api import upload, jobs, reports, search, feedback, health
from backend.database import init_db
from backend.redis_client import init_redis

@asynccontextmanager
async def lifespan(app: FastAPI):
    """Application startup and shutdown events."""
    logger.info("BankShield API starting up...")
    await init_db()
    await init_redis()
    yield
    logger.info("BankShield API shutting down...")

app = FastAPI(
    title="BankShield API",
    description="APK Threat Intelligence Platform for Indian Public Sector Banks",
    version="1.0.0",
    lifespan=lifespan,
)

# CORS — allow React frontend origin
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://localhost:3000"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Route registration
app.include_router(upload.router, prefix="/api", tags=["Upload"])
app.include_router(jobs.router, prefix="/api", tags=["Jobs"])
app.include_router(reports.router, prefix="/api", tags=["Reports"])
app.include_router(search.router, prefix="/api", tags=["Search"])
app.include_router(feedback.router, prefix="/api", tags=["Feedback"])
app.include_router(health.router, tags=["Health"])
```

### 12.2 Upload Route (`backend/api/upload.py`)

```python
from fastapi import APIRouter, UploadFile, File, HTTPException, BackgroundTasks
from fastapi.responses import JSONResponse
import aiofiles
import os
import uuid
from pathlib import Path

from backend.config import settings
from backend.worker.tasks import run_analysis_pipeline
from pipeline.stage1_intake.validator import ApkValidator, ApkValidationError
from pipeline.stage1_intake.hasher import compute_hashes

router = APIRouter()

@router.post("/apk/upload")
async def upload_apk(file: UploadFile = File(...)):
    """
    Upload an APK for threat analysis.
    Returns a job_id for polling the analysis status.
    """
    # Generate job ID and save path
    job_id = f"job-{uuid.uuid4().hex[:12]}"
    upload_dir = Path(settings.APP_UPLOAD_DIR)
    upload_dir.mkdir(parents=True, exist_ok=True)
    
    save_path = upload_dir / f"{job_id}.apk"
    
    # Stream file to disk
    async with aiofiles.open(save_path, "wb") as f:
        while chunk := await file.read(65536):
            await f.write(chunk)
    
    # Validate APK
    validator = ApkValidator()
    try:
        validator.validate(str(save_path))
    except ApkValidationError as e:
        os.unlink(save_path)
        raise HTTPException(status_code=400, detail=str(e))
    
    # Compute hashes and check cache
    hashes = compute_hashes(str(save_path))
    
    # Queue analysis job asynchronously via Celery
    task = run_analysis_pipeline.apply_async(
        args=[str(save_path), job_id, file.filename, hashes],
        task_id=job_id,
        queue="analysis",
    )
    
    return JSONResponse({
        "job_id": job_id,
        "status": "QUEUED",
        "message": "APK accepted for analysis. Poll /api/jobs/{job_id} for status.",
        "sha256": hashes["sha256"],
        "file_name": file.filename,
        "file_size_bytes": hashes["file_size_bytes"],
    })
```

### 12.3 Job Status Route (`backend/api/jobs.py`)

```python
from fastapi import APIRouter, HTTPException
from celery.result import AsyncResult
from backend.worker.celery_app import celery_app
from backend.database import get_db
from backend.models.analysis_result import AnalysisResult
from sqlalchemy import select

router = APIRouter()

@router.get("/jobs/{job_id}")
async def get_job_status(job_id: str):
    """
    Poll analysis job status.
    Returns current stage, progress percentage, and result when complete.
    """
    task = AsyncResult(job_id, app=celery_app)
    
    if task.state == "PENDING":
        return {"job_id": job_id, "status": "QUEUED", "progress": 0}
    
    elif task.state == "PROGRESS":
        info = task.info or {}
        return {
            "job_id": job_id,
            "status": "PROCESSING",
            "current_stage": info.get("stage", "Unknown"),
            "stage_number": info.get("stage_num", 0),
            "total_stages": 9,
            "progress": info.get("progress", 0),
            "message": info.get("message", ""),
        }
    
    elif task.state == "SUCCESS":
        return {
            "job_id": job_id,
            "status": "COMPLETED",
            "progress": 100,
            "risk_score": task.result.get("ml", {}).get("ml_risk_score"),
            "classification": task.result.get("ml", {}).get("classification"),
            "result_url": f"/api/reports/{job_id}",
        }
    
    elif task.state == "FAILURE":
        return {
            "job_id": job_id,
            "status": "FAILED",
            "error": str(task.info),
        }
    
    raise HTTPException(status_code=404, detail=f"Job {job_id} not found")
```

### 12.4 Pipeline Orchestration (`backend/worker/pipeline.py`)

```python
from celery import current_task
from loguru import logger
import shutil
import os
from pathlib import Path

# Stage imports
from pipeline.stage2_static.decompiler import Decompiler
from pipeline.stage2_static.manifest_parser import ManifestParser
from pipeline.stage2_static.permission_analyzer import classify_permissions
from pipeline.stage2_static.cert_analyzer import CertificateAnalyzer
from pipeline.stage2_static.string_extractor import StringExtractor
from pipeline.stage3_twin.engine import AppTwinEngine
from pipeline.stage4_dynamic.mobsf_client import MobSFClient
from pipeline.stage4_dynamic.sandbox_runner import SandboxRunner
from pipeline.stage5_features.extractor import FeatureExtractor
from pipeline.stage6_ml.predictor import MLPredictor
from pipeline.stage6_ml.explainer import SHAPExplainer
from pipeline.stage7_genai.ollama_client import OllamaClient
from pipeline.stage7_genai.prompt_builder import build_narrative_prompt, SYSTEM_PROMPT
from pipeline.stage7_genai.mitre_mapper import map_techniques
from pipeline.stage8_graph.neo4j_client import Neo4jClient
from pipeline.stage8_graph.graph_writer import GraphWriter
from pipeline.stage9_report.pdf_generator import ThreatReportPDF
from pipeline.stage9_report.ioc_exporter import IOCExporter

from backend.config import settings

def _update_progress(stage_num: int, stage_name: str, progress: int, message: str = ""):
    """Update Celery task state for frontend polling."""
    current_task.update_state(
        state="PROGRESS",
        meta={
            "stage_num": stage_num,
            "stage": stage_name,
            "progress": progress,
            "message": message,
        }
    )

async def run_full_pipeline(apk_path: str, job_id: str, 
                             file_name: str, hashes: dict) -> dict:
    """
    Orchestrates all 9 analysis stages sequentially.
    Updates Celery task state at each stage for progress tracking.
    """
    work_dir = Path(settings.APP_WORK_DIR) / job_id
    work_dir.mkdir(parents=True, exist_ok=True)
    
    analysis = {
        "job_id": job_id,
        "intake": {**hashes, "file_name": file_name},
    }
    
    try:
        # ─────────────────────────────────────────
        # STAGE 2: Static Analysis
        # ─────────────────────────────────────────
        _update_progress(2, "STATIC_ANALYSIS", 10, "Decompiling APK...")
        
        decompiler = Decompiler(str(work_dir))
        apktool_out = decompiler.decompile_apktool(apk_path)
        jadx_out = decompiler.decompile_jadx(apk_path)
        
        _update_progress(2, "STATIC_ANALYSIS", 18, "Parsing manifest and permissions...")
        
        manifest = ManifestParser().parse(str(apktool_out))
        permissions = classify_permissions(manifest["permissions"])
        certificate = CertificateAnalyzer().analyze(apk_path)
        strings = StringExtractor().extract(str(apktool_out))
        
        analysis["static"] = {
            "manifest": manifest,
            "permissions": permissions,
            "certificate": certificate,
            "strings": strings,
        }
        
        # ─────────────────────────────────────────
        # STAGE 3: App Twin Detection
        # ─────────────────────────────────────────
        _update_progress(3, "TWIN_DETECTION", 25, "Comparing against real PSB apps...")
        
        if settings.ENABLE_TWIN_ENGINE:
            twin_engine = AppTwinEngine()
            analysis["twin"] = twin_engine.analyze(apk_path, analysis["static"], str(work_dir))
        else:
            analysis["twin"] = {"status": "DISABLED"}
        
        # ─────────────────────────────────────────
        # STAGE 4: Dynamic Analysis
        # ─────────────────────────────────────────
        _update_progress(4, "DYNAMIC_ANALYSIS", 40, "Running APK in sandbox...")
        
        if settings.ENABLE_DYNAMIC_ANALYSIS:
            runner = SandboxRunner(
                MobSFClient(settings.MOBSF_URL, settings.MOBSF_API_KEY)
            )
            analysis["dynamic"] = await runner.run(apk_path)
        else:
            analysis["dynamic"] = {"status": "DISABLED"}
        
        # ─────────────────────────────────────────
        # STAGE 5: Feature Extraction
        # ─────────────────────────────────────────
        _update_progress(5, "FEATURE_EXTRACTION", 55, "Extracting feature vector...")
        
        extractor = FeatureExtractor()
        feature_vector = extractor.extract(
            analysis["static"],
            analysis["twin"],
            analysis.get("dynamic")
        )
        analysis["feature_vector"] = feature_vector.tolist()
        
        # ─────────────────────────────────────────
        # STAGE 6: ML Scoring
        # ─────────────────────────────────────────
        _update_progress(6, "ML_SCORING", 65, "Running ML risk models...")
        
        predictor = MLPredictor()
        ml_result = predictor.predict(feature_vector)
        
        explainer = SHAPExplainer()
        shap_result = explainer.explain(feature_vector)
        
        analysis["ml"] = {**ml_result, "shap_explanation": shap_result}
        
        # ─────────────────────────────────────────
        # STAGE 7: GenAI Narrative
        # ─────────────────────────────────────────
        _update_progress(7, "GENAI_NARRATIVE", 75, "Generating threat narrative with AI...")
        
        if settings.ENABLE_GENAI:
            ollama = OllamaClient(settings.OLLAMA_URL, settings.OLLAMA_MODEL)
            prompt = build_narrative_prompt(analysis)
            narrative = await ollama.generate(prompt, SYSTEM_PROMPT)
            mitre = map_techniques(analysis["static"], analysis["twin"], analysis.get("dynamic", {}))
            
            analysis["genai"] = {
                "status": "COMPLETED",
                "narrative": narrative,
                "mitre_techniques": mitre,
                "model_used": settings.OLLAMA_MODEL,
            }
        else:
            analysis["genai"] = {"status": "DISABLED"}
        
        # ─────────────────────────────────────────
        # STAGE 8: Knowledge Graph
        # ─────────────────────────────────────────
        _update_progress(8, "KNOWLEDGE_GRAPH", 85, "Linking to fraud campaign graph...")
        
        if settings.ENABLE_KNOWLEDGE_GRAPH:
            neo4j = Neo4jClient(settings.NEO4J_URI, settings.NEO4J_USER, settings.NEO4J_PASSWORD)
            writer = GraphWriter(neo4j)
            
            await writer.write_apk_node(analysis)
            await writer.write_certificate_relationship(analysis)
            await writer.write_c2_relationships(analysis)
            await writer.write_bank_cloning_relationship(analysis)
            
            campaign_links = await writer.detect_campaigns(analysis["intake"]["sha256"])
            analysis["graph"] = {
                "status": "COMPLETED",
                "campaign_linkages": campaign_links,
                "total_linked_apks": len(campaign_links),
            }
            await neo4j.close()
        
        # ─────────────────────────────────────────
        # STAGE 9: Report Generation
        # ─────────────────────────────────────────
        _update_progress(9, "REPORT_GENERATION", 93, "Generating PDF report...")
        
        report_dir = Path(settings.APP_WORK_DIR) / job_id / "reports"
        report_dir.mkdir(exist_ok=True)
        
        pdf_path = str(report_dir / f"bankshield_report_{job_id}.pdf")
        ThreatReportPDF().generate(analysis, pdf_path)
        
        ioc_exporter = IOCExporter()
        ioc_json_path = str(report_dir / f"iocs_{job_id}.json")
        ioc_stix_path = str(report_dir / f"iocs_{job_id}.stix.json")
        
        with open(ioc_json_path, "w") as f:
            f.write(ioc_exporter.export_json(analysis))
        with open(ioc_stix_path, "w") as f:
            f.write(ioc_exporter.export_stix(analysis))
        
        analysis["reports"] = {
            "pdf_path": pdf_path,
            "ioc_json_path": ioc_json_path,
            "ioc_stix_path": ioc_stix_path,
        }
        
        _update_progress(9, "COMPLETED", 100, "Analysis complete.")
        logger.success(f"Pipeline completed for job {job_id}. Risk: {analysis['ml']['ml_risk_score']}/100")
        
        return analysis
    
    except Exception as e:
        logger.error(f"Pipeline failed at job {job_id}: {e}")
        raise
    
    finally:
        # Cleanup decompiled output to save disk space (keep APK + reports)
        if (work_dir / "apktool_out").exists():
            shutil.rmtree(work_dir / "apktool_out")
        if (work_dir / "jadx_out").exists():
            shutil.rmtree(work_dir / "jadx_out")
```

---

## 13. Frontend Dashboard (React.js)

### 13.1 Setup

```bash
cd frontend
npm create vite@latest . -- --template react
npm install
npm install axios react-router-dom recharts @nivo/network lucide-react
```

### 13.2 Main App (`frontend/src/App.jsx`)

```jsx
import React from "react";
import { BrowserRouter, Routes, Route } from "react-router-dom";
import Dashboard from "./pages/Dashboard";
import AnalysisResult from "./pages/AnalysisResult";
import Search from "./pages/Search";
import Navbar from "./components/Navbar";
import "./index.css";

export default function App() {
  return (
    <BrowserRouter>
      <div className="app-shell">
        <Navbar />
        <main className="main-content">
          <Routes>
            <Route path="/" element={<Dashboard />} />
            <Route path="/result/:jobId" element={<AnalysisResult />} />
            <Route path="/search" element={<Search />} />
          </Routes>
        </main>
      </div>
    </BrowserRouter>
  );
}
```

### 13.3 Upload Zone Component (`frontend/src/components/UploadZone.jsx`)

```jsx
import React, { useState, useRef } from "react";
import { useNavigate } from "react-router-dom";
import { uploadApk } from "../utils/api";

export default function UploadZone() {
  const [dragActive, setDragActive] = useState(false);
  const [uploading, setUploading] = useState(false);
  const [error, setError] = useState(null);
  const inputRef = useRef(null);
  const navigate = useNavigate();

  const handleFile = async (file) => {
    if (!file.name.endsWith(".apk")) {
      setError("Only .apk files are accepted");
      return;
    }
    if (file.size > 150 * 1024 * 1024) {
      setError("File exceeds 150 MB limit");
      return;
    }

    setUploading(true);
    setError(null);

    try {
      const result = await uploadApk(file);
      navigate(`/result/${result.job_id}`);
    } catch (err) {
      setError(err.response?.data?.detail || "Upload failed. Please try again.");
    } finally {
      setUploading(false);
    }
  };

  const handleDrop = (e) => {
    e.preventDefault();
    setDragActive(false);
    if (e.dataTransfer.files[0]) handleFile(e.dataTransfer.files[0]);
  };

  return (
    <div
      id="upload-zone"
      className={`upload-zone ${dragActive ? "drag-active" : ""} ${uploading ? "uploading" : ""}`}
      onDragOver={(e) => { e.preventDefault(); setDragActive(true); }}
      onDragLeave={() => setDragActive(false)}
      onDrop={handleDrop}
      onClick={() => !uploading && inputRef.current?.click()}
    >
      <input
        ref={inputRef}
        type="file"
        accept=".apk"
        style={{ display: "none" }}
        onChange={(e) => handleFile(e.target.files[0])}
      />

      {uploading ? (
        <div className="upload-loading">
          <div className="spinner" />
          <p>Uploading and queuing analysis...</p>
        </div>
      ) : (
        <div className="upload-prompt">
          <div className="upload-icon">📱</div>
          <h3>Drop APK Here</h3>
          <p>or click to browse</p>
          <span className="upload-hint">Maximum size: 150 MB • .apk files only</span>
        </div>
      )}

      {error && (
        <div className="upload-error" role="alert">
          ⚠️ {error}
        </div>
      )}
    </div>
  );
}
```

### 13.4 Job Status Poller Hook (`frontend/src/hooks/useJobPoller.js`)

```js
import { useState, useEffect, useRef } from "react";
import { getJobStatus } from "../utils/api";

const STAGES = [
  "Intake & Validation",
  "Static Analysis",
  "App Twin Detection",
  "Dynamic Sandbox",
  "Feature Extraction",
  "ML Scoring",
  "GenAI Narrative",
  "Knowledge Graph",
  "Report Generation",
];

export function useJobPoller(jobId) {
  const [status, setStatus] = useState("QUEUED");
  const [progress, setProgress] = useState(0);
  const [currentStage, setCurrentStage] = useState("Queued");
  const [stageNumber, setStageNumber] = useState(0);
  const [result, setResult] = useState(null);
  const [error, setError] = useState(null);
  const intervalRef = useRef(null);

  useEffect(() => {
    if (!jobId) return;

    const poll = async () => {
      try {
        const data = await getJobStatus(jobId);
        setStatus(data.status);
        setProgress(data.progress || 0);
        setCurrentStage(data.current_stage || STAGES[data.stage_number - 1] || "Processing");
        setStageNumber(data.stage_number || 0);

        if (data.status === "COMPLETED") {
          clearInterval(intervalRef.current);
          // Fetch full result
          const fullResult = await fetch(`/api/reports/${jobId}`).then(r => r.json());
          setResult(fullResult);
        } else if (data.status === "FAILED") {
          clearInterval(intervalRef.current);
          setError(data.error || "Analysis failed");
        }
      } catch (err) {
        setError("Connection error — retrying...");
      }
    };

    // Poll immediately, then every 3 seconds
    poll();
    intervalRef.current = setInterval(poll, 3000);

    return () => clearInterval(intervalRef.current);
  }, [jobId]);

  return { status, progress, currentStage, stageNumber, result, error, stages: STAGES };
}
```

### 13.5 Risk Score Dial Component (`frontend/src/components/RiskScoreDial.jsx`)

```jsx
import React from "react";

const RISK_COLORS = {
  CRITICAL: "#DC2626",
  HIGH: "#EA580C",
  MEDIUM: "#D97706",
  LOW: "#16A34A",
};

export default function RiskScoreDial({ score, classification }) {
  const color = RISK_COLORS[classification] || "#64748B";
  
  // SVG arc calculation
  const radius = 80;
  const circumference = Math.PI * radius;  // Half circle
  const fillLength = (score / 100) * circumference;
  const gapLength = circumference - fillLength;

  return (
    <div id="risk-score-dial" className="risk-dial-container">
      <svg width="200" height="120" viewBox="0 0 200 120">
        {/* Background arc */}
        <path
          d="M 20 100 A 80 80 0 0 1 180 100"
          fill="none"
          stroke="#E2E8F0"
          strokeWidth="16"
          strokeLinecap="round"
        />
        {/* Score arc */}
        <path
          d="M 20 100 A 80 80 0 0 1 180 100"
          fill="none"
          stroke={color}
          strokeWidth="16"
          strokeLinecap="round"
          strokeDasharray={`${fillLength} ${gapLength}`}
          style={{ transition: "stroke-dasharray 1s ease-in-out" }}
        />
        {/* Score text */}
        <text x="100" y="88" textAnchor="middle"
              fontSize="32" fontWeight="bold" fill={color}>
          {Math.round(score)}
        </text>
        <text x="100" y="108" textAnchor="middle"
              fontSize="11" fill="#64748B">
          {classification}
        </text>
      </svg>
      <p className="dial-label">Risk Score / 100</p>
    </div>
  );
}
```

### 13.6 API Utility (`frontend/src/utils/api.js`)

```js
import axios from "axios";

const API = axios.create({
  baseURL: import.meta.env.VITE_API_URL || "http://localhost:8000",
  timeout: 30000,
});

export async function uploadApk(file) {
  const formData = new FormData();
  formData.append("file", file);
  const response = await API.post("/api/apk/upload", formData, {
    headers: { "Content-Type": "multipart/form-data" },
  });
  return response.data;
}

export async function getJobStatus(jobId) {
  const response = await API.get(`/api/jobs/${jobId}`);
  return response.data;
}

export async function getReport(jobId) {
  const response = await API.get(`/api/reports/${jobId}`);
  return response.data;
}

export async function downloadPDF(jobId) {
  const response = await API.get(`/api/reports/${jobId}/pdf`, {
    responseType: "blob"
  });
  const url = URL.createObjectURL(new Blob([response.data]));
  const a = document.createElement("a");
  a.href = url;
  a.download = `bankshield_report_${jobId}.pdf`;
  a.click();
  URL.revokeObjectURL(url);
}

export async function downloadIOC(jobId, format = "json") {
  const response = await API.get(`/api/reports/${jobId}/ioc?format=${format}`, {
    responseType: "blob"
  });
  const url = URL.createObjectURL(new Blob([response.data]));
  const a = document.createElement("a");
  a.href = url;
  a.download = `iocs_${jobId}.${format === "stix" ? "stix.json" : "json"}`;
  a.click();
  URL.revokeObjectURL(url);
}

export async function submitFeedback(jobId, verdict, notes) {
  const response = await API.post("/api/feedback", {
    job_id: jobId,
    analyst_verdict: verdict,
    analyst_notes: notes,
  });
  return response.data;
}

export async function searchReports(query) {
  const response = await API.get(`/api/search?q=${encodeURIComponent(query)}`);
  return response.data;
}
```

---

## 14. Docker Compose Deployment

### 14.1 `docker-compose.yml` (Production)

```yaml
version: "3.9"

services:

  # ── PostgreSQL ────────────────────────────────────────────────────────
  postgres:
    image: postgres:16-alpine
    restart: unless-stopped
    environment:
      POSTGRES_DB: ${POSTGRES_DB}
      POSTGRES_USER: ${POSTGRES_USER}
      POSTGRES_PASSWORD: ${POSTGRES_PASSWORD}
    volumes:
      - postgres_data:/var/lib/postgresql/data
    healthcheck:
      test: ["CMD-SHELL", "pg_isready -U ${POSTGRES_USER}"]
      interval: 10s
      retries: 5

  # ── Redis ─────────────────────────────────────────────────────────────
  redis:
    image: redis:7-alpine
    restart: unless-stopped
    command: redis-server --requirepass ${REDIS_PASSWORD:-changeme}
    volumes:
      - redis_data:/data
    healthcheck:
      test: ["CMD", "redis-cli", "ping"]
      interval: 10s
      retries: 5

  # ── FastAPI Backend ────────────────────────────────────────────────────
  backend:
    build:
      context: ./backend
      dockerfile: Dockerfile
    restart: unless-stopped
    env_file: .env
    ports:
      - "8000:8000"
    volumes:
      - apk_uploads:/tmp/bankshield/uploads
      - apk_work:/tmp/bankshield/work
      - ./pipeline:/app/pipeline:ro      # Mount pipeline code
      - ./corpus:/corpus:ro              # Mount PSB corpus (read-only)
    depends_on:
      postgres:
        condition: service_healthy
      redis:
        condition: service_healthy
    command: uvicorn main:app --host 0.0.0.0 --port 8000 --workers 2

  # ── Celery Worker ──────────────────────────────────────────────────────
  worker:
    build:
      context: ./backend
      dockerfile: Dockerfile
    restart: unless-stopped
    env_file: .env
    volumes:
      - apk_uploads:/tmp/bankshield/uploads
      - apk_work:/tmp/bankshield/work
      - ./pipeline:/app/pipeline:ro
      - ./corpus:/corpus:ro
    depends_on:
      postgres:
        condition: service_healthy
      redis:
        condition: service_healthy
      mobsf:
        condition: service_started
      ollama:
        condition: service_started
    command: >
      celery -A backend.worker.celery_app worker
      --loglevel=info
      --concurrency=2
      --queues=analysis
      --max-tasks-per-child=10

  # ── Celery Flower (Monitoring) ─────────────────────────────────────────
  flower:
    build:
      context: ./backend
      dockerfile: Dockerfile
    restart: unless-stopped
    env_file: .env
    ports:
      - "5555:5555"
    depends_on:
      - redis
    command: >
      celery -A backend.worker.celery_app flower
      --port=5555 --basic-auth=admin:changeme

  # ── MobSF Dynamic Sandbox ─────────────────────────────────────────────
  mobsf:
    image: opensecurity/mobile-security-framework-mobsf:latest
    restart: unless-stopped
    ports:
      - "8001:8000"
    volumes:
      - mobsf_data:/home/mobsf/.MobSF
    devices:
      - /dev/kvm:/dev/kvm          # Required for Android AVD
    privileged: true               # Required for emulator
    environment:
      - MOBSF_API_KEY=${MOBSF_API_KEY}

  # ── Ollama (Local LLM) ────────────────────────────────────────────────
  ollama:
    image: ollama/ollama:latest
    restart: unless-stopped
    ports:
      - "11434:11434"
    volumes:
      - ollama_models:/root/.ollama
    # Uncomment for GPU acceleration:
    # deploy:
    #   resources:
    #     reservations:
    #       devices:
    #         - driver: nvidia
    #           count: 1
    #           capabilities: [gpu]

  # ── Neo4j (Local dev only — use AuraDB in production) ────────────────
  neo4j:
    image: neo4j:5-community
    restart: unless-stopped
    ports:
      - "7474:7474"    # Browser UI
      - "7687:7687"    # Bolt protocol
    environment:
      NEO4J_AUTH: neo4j/${NEO4J_PASSWORD:-changeme}
      NEO4J_PLUGINS: '["apoc"]'
    volumes:
      - neo4j_data:/data

  # ── React Frontend ─────────────────────────────────────────────────────
  frontend:
    build:
      context: ./frontend
      dockerfile: Dockerfile
    restart: unless-stopped
    ports:
      - "3000:80"
    depends_on:
      - backend

  # ── Nginx Reverse Proxy ────────────────────────────────────────────────
  nginx:
    image: nginx:alpine
    restart: unless-stopped
    ports:
      - "80:80"
      - "443:443"
    volumes:
      - ./nginx/nginx.conf:/etc/nginx/nginx.conf:ro
      - ./nginx/ssl:/etc/nginx/ssl:ro      # SSL certs
    depends_on:
      - backend
      - frontend

volumes:
  postgres_data:
  redis_data:
  mobsf_data:
  ollama_models:
  neo4j_data:
  apk_uploads:
  apk_work:
```

### 14.2 Nginx Config (`nginx/nginx.conf`)

```nginx
events { worker_connections 1024; }

http {
    upstream backend { server backend:8000; }
    upstream frontend { server frontend:80; }

    server {
        listen 80;
        server_name _;
        return 301 https://$host$request_uri;
    }

    server {
        listen 443 ssl;
        server_name bankshield.yourdomain.in;

        ssl_certificate /etc/nginx/ssl/cert.pem;
        ssl_certificate_key /etc/nginx/ssl/key.pem;

        # API routes → FastAPI
        location /api/ {
            proxy_pass http://backend;
            proxy_set_header Host $host;
            proxy_set_header X-Real-IP $remote_addr;
            client_max_body_size 200M;    # Allow large APK uploads
        }

        # Health check
        location /health {
            proxy_pass http://backend;
        }

        # Everything else → React SPA
        location / {
            proxy_pass http://frontend;
            proxy_set_header Host $host;
        }
    }
}
```

### 14.3 One-Command Startup

```bash
# First-time setup
cp .env.example .env
# Edit .env with your real credentials

# Pull Ollama models (one-time, run after containers start)
docker compose up -d ollama
docker compose exec ollama ollama pull mistral

# Start everything
docker compose up -d

# Run database migrations
docker compose exec backend alembic upgrade head

# Verify all services healthy
docker compose ps

# View logs
docker compose logs -f worker
```

---

## 15. Testing Strategy

### 15.1 Unit Tests

```bash
# Run all unit tests
pytest tests/unit/ -v --cov=pipeline --cov-report=html
```

Key unit test targets:
```
tests/unit/
├── test_validator.py           # APK validation edge cases
├── test_manifest_parser.py     # Malformed manifest handling
├── test_permission_classifier.py
├── test_cert_analyzer.py       # Self-signed, expired, debug cert detection
├── test_feature_extractor.py   # 52-feature vector shape + range validation
├── test_twin_scorer.py         # Weighted fusion formula
├── test_mitre_mapper.py        # Technique mapping coverage
└── test_ioc_exporter.py        # JSON + STIX schema validation
```

### 15.2 Integration Tests

```bash
pytest tests/integration/ -v -m "not requires_mobsf"
```

```
tests/integration/
├── test_pipeline_benign.py     # Known-clean APK scores < 40
├── test_pipeline_malware.py    # Known-malware APK scores > 65
├── test_pipeline_clone.py      # Synthetic clone scores > 85
└── test_api_upload.py          # Full upload → job → result API flow
```

### 15.3 Golden Set Validation

Maintain a set of 50 APKs with known ground-truth labels:

```python
# tests/fixtures/golden_set.json
[
  {
    "file": "sbi_yono_genuine_3.2.1.apk",
    "expected_classification": "LOW",
    "expected_score_max": 25,
    "source": "Google Play Store (verified)"
  },
  {
    "file": "boi_clone_nov2024.apk",
    "expected_classification": "CRITICAL",
    "expected_score_min": 85,
    "source": "CERT-In advisory CA-2024-023"
  }
]
```

```bash
# Run golden set evaluation
python scripts/evaluate_golden_set.py --report
```

### 15.4 Performance Testing

```bash
# APKs per hour throughput test (target: ≥ 12 APKs/hour on 8-core machine)
locust -f tests/performance/locustfile.py --headless -u 5 -r 1 --run-time 1h
```

---

## 16. Security Hardening

### 16.1 Input Security
- All APKs are stored with UUID filenames; original filenames are only used in display
- File type is validated by `libmagic` (byte-level), not file extension
- APK size limit: 150 MB hard-enforced at upload
- Work directories are per-job, sandboxed, and cleaned up after analysis

### 16.2 Sandbox Isolation
- MobSF dynamic analysis runs in a dedicated container with `--privileged` only for the emulator
- No APK ever executes on the host system
- Network traffic from the sandbox is captured but all real outbound connections are blocked by Docker network rules:

```yaml
# docker-compose.yml — sandbox network isolation
mobsf:
  networks:
    - sandbox_net        # Isolated network, no internet access
    - internal_net       # Access to backend only

networks:
  sandbox_net:
    internal: true       # No internet access
  internal_net:
    internal: true
```

### 16.3 API Security
```python
# backend/main.py — Rate limiting
from slowapi import Limiter
from slowapi.util import get_remote_address

limiter = Limiter(key_func=get_remote_address)
app.state.limiter = limiter

@router.post("/apk/upload")
@limiter.limit("10/hour")            # 10 uploads per IP per hour
async def upload_apk(request: Request, file: UploadFile = File(...)):
    ...
```

### 16.4 Secrets Management
- All secrets in `.env` file — never committed to git
- `.gitignore` must include: `.env`, `corpus/apps/`, `pipeline/stage6_ml/models/*.pkl`
- In production: use Docker secrets or HashiCorp Vault

### 16.5 Data Classification
- All analysis results are classified **CONFIDENTIAL**
- PDF reports include "CONFIDENTIAL" watermark
- Database backups must be encrypted at rest
- Logs must never contain APK content or raw credentials

---

## 17. Operational Runbooks

### 17.1 Daily Maintenance Checklist

```bash
# 1. Check all services are healthy
docker compose ps

# 2. Check disk usage (APK uploads accumulate)
du -sh /tmp/bankshield/

# 3. Run daily malware pull from MalwareBazaar
python scripts/daily_malware_pull.py

# 4. Check Celery queue depth
docker compose exec backend celery -A backend.worker.celery_app inspect active_queues

# 5. Check Neo4j graph size
# Visit http://localhost:7474 → run: MATCH (n) RETURN count(n)
```

### 17.2 Updating PSB Corpus

When a PSB bank releases a new app version:

```bash
# 1. Pull new APK via ADB
adb pull /data/app/com.sbi.lotusintouch-xxx/base.apk ./corpus/apps/sbi_yono_new.apk

# 2. Rebuild registry entry
python corpus/registry_builder.py --apk corpus/apps/sbi_yono_new.apk --bank "State Bank of India"

# 3. Validate registry JSON
python -c "import json; json.load(open('pipeline/stage3_twin/psb_registry.json'))"

# 4. Restart workers to load new registry
docker compose restart worker
```

### 17.3 Model Retraining Trigger

```bash
# Manually trigger model retraining when retraining queue has > 100 samples
python training/04_train_baseline.py
python training/05_finetune_banking.py
python training/07_train_stacking.py
python training/08_evaluate.py

# If evaluation passes (AUC ≥ previous - 0.01):
cp training/output/rf_latest.pkl pipeline/stage6_ml/models/rf_v1.X.pkl
cp training/output/xgb_latest.pkl pipeline/stage6_ml/models/xgb_v1.X.pkl
cp training/output/meta_latest.pkl pipeline/stage6_ml/models/meta_learner_v1.X.pkl
docker compose restart worker
```

### 17.4 CERT-In Submission Workflow

When an APK scores CRITICAL (≥ 85):

1. Download PDF report from dashboard
2. Download JSON IOCs
3. File incident at [CERT-In Incident Reporting Portal](https://www.cert-in.org.in/)
   - Category: **Malicious Code / Mobile Malware**
   - Attach: PDF report + IOC JSON
4. If linked to active fraud campaign (>5 linked APKs in Neo4j):
   - Also email to `incident@cert-in.org.in` with subject `[URGENT] PSB Clone Campaign — [Bank Name]`
5. Coordinate with bank CISO to push CERT-In advisory to all PSB customers

---

## Appendix A — Complete Feature Schema

See `training/feature_schema.json` for the full 52-feature specification with data types, normalization methods, and source (which analysis stage produces each feature).

## Appendix B — PSB Registry Maintenance Schedule

| Bank | Update Trigger | Registry Owner |
|---|---|---|
| SBI YONO | Any Play Store update | Weekly check |
| BOI Mobile | Any Play Store update | Weekly check |
| All others | Quarterly review | Monthly check |

## Appendix C — Environment Compatibility Matrix

| Component | Minimum Version | Tested Version |
|---|---|---|
| Ubuntu | 22.04 LTS | 22.04 LTS |
| Docker | 24.0 | 26.1 |
| Python | 3.10 | 3.11 |
| Java | 11 | 11 |
| Apktool | 2.8 | 2.9.3 |
| JADX | 1.4 | 1.4.7 |
| Node.js | 18 | 20 LTS |
| Ollama | 0.1.30 | 0.1.45 |
| Neo4j | 5.0 | 5.20 |

---

*Document Version: 1.0 | BankShield Project | Complete End-to-End Development Guide*
*Cross-references: `bankshield_app_twin_and_datasets.md` (App Twin Engine + Dataset Strategy)*
