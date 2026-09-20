> **Implementation update:** The historical designs and numerical targets below are not measured production results. See [the current ML audit](docs/ml_accuracy_audit.md) for schema v2, independent labels, grouped evaluation, and deployment restrictions.

# BankShield — App Twin Detection Engine & Dataset Strategy

> **Document Scope**: Technical deep-dive into the App Twin Detection Engine architecture, its five-level comparison pipeline, and the complete dataset acquisition, preprocessing, and model training strategy for achieving production-grade accuracy on Indian PSB clone detection.

---

## Table of Contents

1. [App Twin Detection Engine — How It Works](#1-app-twin-detection-engine--how-it-works)
   - 1.1 [Problem It Solves](#11-problem-it-solves)
   - 1.2 [Engine Architecture Overview](#12-engine-architecture-overview)
   - 1.3 [Level 1 — Certificate Fingerprint Comparison](#13-level-1--certificate-fingerprint-comparison)
   - 1.4 [Level 2 — Package & Manifest Structural Diff](#14-level-2--package--manifest-structural-diff)
   - 1.5 [Level 3 — Code Structure & AST Diff](#15-level-3--code-structure--ast-diff)
   - 1.6 [Level 4 — UI Screen Perceptual Comparison](#16-level-4--ui-screen-perceptual-comparison)
   - 1.7 [Level 5 — Network Endpoint Diff](#17-level-5--network-endpoint-diff)
   - 1.8 [Tampering Report & Scoring](#18-tampering-report--scoring)
   - 1.9 [Implementation Code Walkthrough](#19-implementation-code-walkthrough)
2. [Dataset Strategy — Acquisition, Preprocessing & Training](#2-dataset-strategy--acquisition-preprocessing--training)
   - 2.1 [Dataset Inventory](#21-dataset-inventory)
   - 2.2 [Drebin Dataset — Deep Dive](#22-drebin-dataset--deep-dive)
   - 2.3 [CICMaldroid 2020 — Deep Dive](#23-cicmaldroid-2020--deep-dive)
   - 2.4 [AndroZoo — Deep Dive](#24-androzoo--deep-dive)
   - 2.5 [Live Threat Intelligence Feeds](#25-live-threat-intelligence-feeds)
   - 2.6 [PSB Real App Reference Corpus](#26-psb-real-app-reference-corpus)
3. [Model Training Pipeline](#3-model-training-pipeline)
   - 3.1 [Feature Engineering](#31-feature-engineering)
   - 3.2 [Model Architecture](#32-model-architecture)
   - 3.3 [Training & Fine-Tuning Procedure](#33-training--fine-tuning-procedure)
   - 3.4 [Evaluation & Accuracy Targets](#34-evaluation--accuracy-targets)
   - 3.5 [Continuous Learning Loop](#35-continuous-learning-loop)

---

## 1. App Twin Detection Engine — How It Works

### 1.1 Problem It Solves

Signature-based tools (VirusTotal, Play Protect) work by comparing an APK's hash or code patterns against a database of **known** malicious files. They fail catastrophically against **clone attacks** because:

- The **majority of code** in a cloned banking app is **genuine** — copied verbatim from the real app.
- Only a **small injected payload** (3–15 classes out of hundreds) is malicious.
- A fresh clone has no prior signature → **0/72 on VirusTotal** on day zero.

The App Twin Engine inverts this logic:

> Instead of asking *"Is this app known-bad?"*, it asks *"How different is this app from the known-good real PSB app — and where exactly were the changes injected?"*

This is structurally immune to zero-day clone attacks.

---

### 1.2 Engine Architecture Overview

```
 ┌──────────────────────────────────────────────────────────────────────┐
 │                      App Twin Detection Engine                       │
 │                                                                      │
 │   INPUT A: Suspicious APK          INPUT B: Real PSB APK (corpus)   │
 │         │                                    │                       │
 │         ▼                                    ▼                       │
 │   ┌─────────────┐                    ┌─────────────┐                │
 │   │  Decompiler  │                    │  Decompiler  │               │
 │   │ Apktool+JADX │                    │ Apktool+JADX │               │
 │   └──────┬──────┘                    └──────┬──────┘               │
 │          │                                  │                        │
 │          ▼                                  ▼                        │
 │   ┌──────────────────────────────────────────────────────┐          │
 │   │              5-Level Comparison Pipeline              │          │
 │   │                                                       │          │
 │   │  L1: Certificate Fingerprint   ──► CERT_MATCH_SCORE  │          │
 │   │  L2: Manifest & Permissions    ──► PERM_DELTA_SCORE  │          │
 │   │  L3: Code / AST Diff           ──► CODE_TAMPER_SCORE │          │
 │   │  L4: UI Perceptual Hash        ──► UI_CLONE_SCORE    │          │
 │   │  L5: Network Endpoint Diff     ──► C2_INJECT_SCORE   │          │
 │   └──────────────────────────────────────────────────────┘          │
 │                          │                                           │
 │                          ▼                                           │
 │              ┌───────────────────────┐                              │
 │              │   Weighted Fusion &   │                              │
 │              │   Tampering Report    │                              │
 │              └───────────────────────┘                              │
 │                          │                                           │
 │              ┌───────────┴───────────┐                              │
 │              ▼                       ▼                              │
 │        Twin Score              Tamper Map                           │
 │        (0–100)          (exact files/lines changed)                 │
 └──────────────────────────────────────────────────────────────────────┘
```

The engine is built as a Python module (`twin_engine/`) that receives two APK file paths and produces a structured `TamperingReport` JSON object.

---

### 1.3 Level 1 — Certificate Fingerprint Comparison

**Goal**: Detect certificate spoofing, self-signed replacements, and stolen certificate abuse.

**How it works**:

Every legitimate Android APK is signed with a developer certificate. The signing certificate's SHA-256 fingerprint is a strong, unforgeable identity marker (assuming the private key is secure). Attackers who clone an APK **must re-sign** it with their own key, leaving a detectable mismatch.

**Steps**:

1. Extract `META-INF/*.RSA` or `*.DSA` from both APKs using `apksigner` or `androguard`.
2. Parse the DER-encoded certificate using Python's `cryptography` library.
3. Compute `SHA-256` fingerprint of the DER bytes.
4. Compare against the **PSB Certificate Registry** (a curated JSON file maintained by BankShield listing the official cert fingerprints of all PSB apps).
5. Additionally check:
   - **Issuer CN / O fields**: Legitimate apps are signed by the bank or their vendor (e.g., `O=State Bank of India`). Clone apps often have `O=Android Debug`, `O=UNKNOWN`, or a random string.
   - **Validity period**: Check if cert was issued recently (clone) vs. years ago (legitimate).
   - **Same cert reuse**: Cross-check the cert fingerprint against Neo4j — the same fake cert may have signed 10 other malicious apps.

**Output**:
```json
{
  "level": "L1_CERTIFICATE",
  "real_cert_sha256": "3A:F1:...",
  "suspicious_cert_sha256": "7B:22:...",
  "match": false,
  "suspicious_cert_issuer": "CN=Android Debug, O=Unknown",
  "suspicious_cert_valid_from": "2024-11-03",
  "known_malicious_cert": true,
  "linked_campaigns": ["BoI_Clone_Nov2024", "SBI_Phishing_Wave_3"],
  "score_contribution": 35
}
```

**Weight in final score**: **35 / 100** — highest weight because a certificate mismatch on a banking app is near-definitive evidence of tampering.

---

### 1.4 Level 2 — Package & Manifest Structural Diff

**Goal**: Detect permission injection, added exported components, and package name spoofing.

**How it works**:

The `AndroidManifest.xml` is the app's contract with the OS. Injecting malicious functionality almost always requires **adding new permissions or exported components**. This level performs a granular diff of the decompiled manifest.

**Steps**:

1. Decompile both APKs with `apktool d`.
2. Parse both `AndroidManifest.xml` files using Python's `xml.etree.ElementTree`.
3. Run the following comparisons:

| Check | What is compared | Red Flags |
|---|---|---|
| **Package name** | `manifest.package` attribute | Typosquatting: `com.bankofinida.mobile` vs `com.bankofindia.mobile` |
| **Permission delta** | Set difference of `<uses-permission>` | New: `READ_SMS`, `RECEIVE_SMS`, `SYSTEM_ALERT_WINDOW`, `BIND_ACCESSIBILITY_SERVICE` |
| **Component exports** | All `<activity>`, `<service>`, `<receiver>` with `exported=true` | New exported receivers that can be triggered externally |
| **Intent filters** | All `<intent-filter>` actions | Added SMS/call intercept filters |
| **minSdkVersion** | `android:minSdkVersion` | Lowered to old API = bypasses security features |

4. Classify each added permission by **severity tier**:
   - 🔴 **Critical**: `READ_SMS`, `RECEIVE_SMS`, `BIND_DEVICE_ADMIN`, `BIND_ACCESSIBILITY_SERVICE`
   - 🟠 **High**: `SYSTEM_ALERT_WINDOW`, `RECORD_AUDIO`, `READ_CONTACTS`
   - 🟡 **Medium**: `CAMERA`, `READ_EXTERNAL_STORAGE`

**Output**:
```json
{
  "level": "L2_MANIFEST",
  "package_name_match": true,
  "permissions_added": ["READ_SMS", "RECEIVE_SMS", "SYSTEM_ALERT_WINDOW"],
  "permissions_removed": [],
  "new_exported_receivers": ["com.fake.boi.SmsInterceptReceiver"],
  "new_services": ["com.fake.boi.OtpUploadService"],
  "typosquat_detected": false,
  "critical_permissions_injected": 2,
  "score_contribution": 22
}
```

**Weight in final score**: **22 / 100**

---

### 1.5 Level 3 — Code Structure & AST Diff

**Goal**: Pinpoint exactly which classes and methods were injected or modified by the attacker.

**How it works**:

This is the most technically complex level. JADX decompiles Dalvik bytecode to Java source. We then build **Abstract Syntax Trees (ASTs)** for both apps and perform a structural diff.

**Steps**:

1. Decompile both APKs with JADX: `jadx -d output/ suspicious.apk`
2. Build a **class inventory** for both:
   - Full qualified class name → file path mapping
   - For each class: method names + parameter types + return types
3. **Phase A — Class-level diff** (fast, using `difflib`):
   - Classes present in suspicious app but NOT in real app → **Injected classes** (highest suspicion)
   - Classes present in real app but NOT in suspicious → **Removed classes** (possible defense stripping)
   - Classes present in both → proceed to Phase B
4. **Phase B — Method-level AST diff** (for modified classes):
   - Parse Java source to AST using `javalang` Python library
   - For each shared class, compare method bodies by:
     - Normalized token hash (strips variable names, compares structure)
     - Detection of new API call patterns (e.g., new calls to `SmsManager`, `TelephonyManager`, `HttpURLConnection`)
5. **Phase C — String constant extraction**:
   - Extract all string literals from both APK's smali/dex
   - Delta strings in suspicious app → check against threat intel (C2 URLs, banking keywords, OTP regex patterns)
6. **Smali-level cross-check** (fallback):
   - For obfuscated code where JADX fails, fall back to `apktool` smali output
   - Use `ssdeep` fuzzy hashing to find near-duplicate smali files with small modifications

**Detection patterns this catches**:

| Injected Behavior | Code Signature |
|---|---|
| OTP theft | New `BroadcastReceiver` with `SMS_RECEIVED` intent + SMS body parsing regex |
| Overlay attack | New `View` with `SYSTEM_ALERT_WINDOW` drawn over Activity |
| Keylogger | `AccessibilityService` reading `getText()` from EditText fields |
| C2 exfiltration | New `AsyncTask` or `IntentService` posting data to non-bank URL |
| Credential harvest | WebView with JavaScript injection hooking form submit events |

**Output**:
```json
{
  "level": "L3_CODE",
  "total_classes_real": 412,
  "total_classes_suspicious": 419,
  "injected_classes": [
    "com.fake.boi.SmsInterceptor",
    "com.fake.boi.OtpUploader",
    "com.fake.boi.OverlayService"
  ],
  "removed_classes": [],
  "modified_classes": [
    {
      "class": "com.bankofindia.mobile.LoginActivity",
      "modified_methods": ["onResume", "verifyOtp"],
      "new_api_calls": ["SmsManager.sendTextMessage", "HttpURLConnection.connect"],
      "suspicion": "HIGH"
    }
  ],
  "injected_strings": ["185.234.xx.xx/collect", "otp_steal_v2"],
  "score_contribution": 28
}
```

**Weight in final score**: **28 / 100** — second highest, as injected code is direct evidence.

---

### 1.6 Level 4 — UI Screen Perceptual Comparison

**Goal**: Confirm visual cloning — that the suspicious app was designed to look like the real bank app.

**How it works**:

Visual cloning is the social engineering vector. If an app looks identical to SBI YONO, users install and trust it. This level uses **perceptual image hashing** to compare UI resources.

**Steps**:

1. Extract all drawable resources from both APKs:
   - `res/drawable-*/`, `res/mipmap-*/`, `res/layout/`
2. Render layout XML to images using a headless Android layout inflater (or approximation via `PIL` + manual XML parsing for simple layouts).
3. Compute **perceptual hash (pHash)** for each drawable using Python `imagehash` library.
4. Build a **hash corpus** for the real app: `{drawable_name → phash}`.
5. For each drawable in the suspicious app:
   - Find nearest match in real app corpus using **Hamming distance** on pHash (threshold ≤ 10 bits = visual match).
   - Compute overall **UI similarity score**: `matched_drawables / total_real_drawables × 100`
6. Also compare:
   - App icon (launcher icon pHash match)
   - Splash screen
   - Login screen layout structure

**Thresholds**:

| UI Similarity Score | Classification |
|---|---|
| ≥ 90% | 🔴 **Confirmed visual clone** |
| 75–89% | 🟠 **High likelihood clone** |
| 50–74% | 🟡 **Partial clone / reskin** |
| < 50% | ⚪ **Unrelated app** |

**Output**:
```json
{
  "level": "L4_UI",
  "ui_similarity_score": 94.2,
  "icon_match": true,
  "icon_hamming_distance": 3,
  "matched_drawables": 147,
  "total_real_drawables": 156,
  "classification": "CONFIRMED_VISUAL_CLONE",
  "score_contribution": 10
}
```

**Weight in final score**: **10 / 100** — lower weight because visual cloning alone isn't sufficient for high risk score, but combined with other levels, it seals the verdict.

---

### 1.7 Level 5 — Network Endpoint Diff

**Goal**: Identify C2 servers, phishing domains, and exfiltration endpoints injected into the clone.

**How it works**:

1. Extract all hardcoded strings from both APK's smali/dex that match URL/IP patterns:
   - Regex: `https?://[^\s"']+`, `\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b`
2. Build **canonical endpoint set** for the real PSB app (maintained in PSB corpus registry).
3. Compute **delta endpoints**: URLs/IPs in suspicious app NOT present in real app.
4. For each delta endpoint:
   - Check against **AbuseIPDB API** (IP reputation)
   - Check against **URLhaus** (known malicious domain)
   - Perform **WHOIS lookup**: check registration date (recently registered = suspicious), registrant country
   - Reverse DNS / ASN lookup: hosting on bulletproof hosting providers
5. Flag **geolocation anomalies**: Bank servers should be in India. C2 servers in Malaysia, Russia, Nigeria, Vietnam are red flags.

**Output**:
```json
{
  "level": "L5_NETWORK",
  "legitimate_endpoints": ["api.bankofindia.com", "netbanking.bankofindia.co.in"],
  "injected_endpoints": [
    {
      "url": "http://185.234.xx.xx/api/collect",
      "type": "IP",
      "abuseipdb_score": 98,
      "country": "MY",
      "asn": "AS209103 — Sharktech (Bulletproof)",
      "malicious": true
    },
    {
      "url": "http://boi-update-secure.xyz/login",
      "type": "DOMAIN",
      "urlhaus_match": true,
      "whois_registered": "2024-11-01",
      "days_old": 12,
      "malicious": true
    }
  ],
  "c2_confirmed": true,
  "score_contribution": 5
}
```

**Weight in final score**: **5 / 100** — lowest individual weight, but a confirmed C2 endpoint immediately escalates the final risk score by a bonus +10.

---

### 1.8 Tampering Report & Scoring

The five level scores are fused into a **Twin Similarity Score** and a **Tamper Risk Score**:

```
Twin Similarity = UI_CLONE_SCORE (as %)      → "How much does it look like the real app?"
Tamper Risk     = Weighted sum of L1–L5      → "How malicious is the tampering?"
```

**Weighted Fusion Formula**:

```
Tamper_Risk_Score = (L1_cert × 0.35) +
                    (L2_manifest × 0.22) +
                    (L3_code × 0.28) +
                    (L4_ui × 0.10) +
                    (L5_network × 0.05) +
                    C2_BONUS (flat +10 if confirmed C2)
```

**Risk Classification**:

| Score Range | Classification | Recommended Action |
|---|---|---|
| 85–100 | 🔴 CRITICAL | Immediate CERT-In report; block at network level |
| 65–84 | 🟠 HIGH | Forensic investigation required; notify bank CISO |
| 40–64 | 🟡 MEDIUM | Further manual review; sandbox deeper |
| 0–39 | 🟢 LOW | Likely benign; log and monitor |

**Final Tampering Report structure**:
```json
{
  "report_id": "TWN-20241203-BOI-0047",
  "analysis_timestamp": "2024-12-03T14:23:11Z",
  "suspicious_apk_sha256": "a1b2c3...",
  "matched_real_app": "com.bankofindia.BOIMobile v3.2.1",
  "twin_similarity_score": 94.2,
  "tamper_risk_score": 91,
  "risk_classification": "CRITICAL",
  "levels": { ... },
  "injected_classes": ["SmsInterceptor", "OtpUploader", "OverlayService"],
  "c2_servers": ["185.234.xx.xx", "boi-update-secure.xyz"],
  "mitre_techniques": ["T1412 — Capture SMS Messages", "T1417 — Input Capture"],
  "narrative": "This APK is a near-perfect visual clone of Bank of India Mobile Banking (94.2% UI similarity). It was re-signed with an unknown self-signed certificate and contains 3 injected malicious classes. The SmsInterceptor class intercepts all incoming SMS messages — including OTPs — and exfiltrates them to a C2 server located in Malaysia (IP flagged by AbuseIPDB with score 98/100). The C2 domain was registered 12 days ago. This is consistent with the 'BoI Clone Nov2024' fraud campaign."
}
```

---

### 1.9 Implementation Code Walkthrough

The engine is structured as a Python package:

```
twin_engine/
├── __init__.py
├── decompiler.py          # Apktool + JADX wrappers
├── certificate.py         # L1 — cert extraction + fingerprint comparison
├── manifest_diff.py       # L2 — XML manifest parsing + permission delta
├── code_diff.py           # L3 — AST builder + class/method diff engine
├── ui_comparator.py       # L4 — drawable extraction + pHash comparison
├── network_diff.py        # L5 — URL/IP extraction + threat intel lookups
├── scorer.py              # Weighted fusion + report generation
├── psb_registry.json      # Reference: real PSB app cert fingerprints + endpoints
└── models/
    └── twin_classifier.pkl # (optional) Trained ML layer for ambiguous cases
```

**Key library dependencies**:

```txt
# requirements-twin.txt
apktool>=2.9.0         # APK decompilation (via subprocess)
jadx>=1.4.7            # Smali → Java decompilation (via subprocess)
androguard>=3.3.5      # Certificate + manifest parsing
javalang==0.13.0       # Java source → AST parsing
imagehash==4.3.1       # Perceptual hashing for UI comparison
ssdeep==3.4            # Fuzzy hashing for smali similarity
cryptography>=41.0.0   # Certificate DER parsing
requests>=2.31.0       # Threat intel API calls (AbuseIPDB, URLhaus)
difflib                # stdlib — string/sequence diff
Pillow>=10.0.0         # Image processing for drawables
```

---

## 2. Dataset Strategy — Acquisition, Preprocessing & Training

### 2.1 Dataset Inventory

| Dataset | Type | Size | Primary Use | Access |
|---|---|---|---|---|
| **Drebin** | Static features | 5,560 malware + 123K benign | ML classifier training (baseline) | Free (academic request) |
| **CICMaldroid 2020** | Raw APKs | 17,341 malware APKs | Fine-tuning for banking trojans | Free (CIC website) |
| **AndroZoo** | Raw APKs | 20M+ APKs | Data augmentation + fresh samples | Free API key (academic) |
| **MalwareBazaar** | Live feed | ~200 new samples/day | Continuous retraining trigger | Free REST API |
| **PSB Real App Corpus** | Reference APKs | ~25 apps | App Twin Engine reference ground truth | Manual collection |
| **Synthetic Clone Dataset** | Custom | ~500 clones | App Twin Engine training + evaluation | Self-generated |

---

### 2.2 Drebin Dataset — Deep Dive

**Source**: MPI-SWS, Germany — https://www.sec.cs.tu-bs.de/~danarp/drebin/

**Content**: 5,560 malware APKs from 179 families (2010–2012) + pre-extracted feature vectors in a sparse binary format. Each sample has 545,000+ binary features across 8 feature sets:

| Feature Set | Examples |
|---|---|
| S1 — Hardware Components | `feature::android.hardware.camera` |
| S2 — Requested Permissions | `permission::READ_SMS` |
| S3 — App Components | `activity::com.evil.LoginCapture` |
| S4 — Filtered Intents | `intent::SMS_RECEIVED` |
| S5 — Restricted API | `api::getSubscriberId`, `api::sendTextMessage` |
| S6 — Used Permissions | `uses-permission::READ_PHONE_STATE` |
| S7 — Suspicious API | `api::Runtime.exec`, `api::DexClassLoader` |
| S8 — Network Addresses | `url::http://185.xx.xx.xx` |

**Why it matters**: Drebin is the **standard academic benchmark** — using it allows BankShield's accuracy to be directly compared against published research.

**Limitations**:
- Samples are old (2010–2012); many malware families are extinct.
- No banking-specific trojans in sufficient quantity.
- Feature vectors are pre-extracted — can't re-extract with our own features.

**Acquisition Steps**:
```bash
# 1. Fill academic request form at the Drebin project page
# 2. Download drebin-215-dataset-5560malware-9476-benign.tar.gz
# 3. Also download the feature vectors: sha256_family.csv

# Directory structure after extraction:
drebin/
├── sha256_family.csv          # SHA256 → malware family mapping
├── feature_vectors/           # Pre-extracted sparse feature files
│   ├── <sha256>.data          # One file per APK
└── apks/ (optional)           # Raw APKs if available
```

**Preprocessing for BankShield**:
```python
# Step 1: Load Drebin feature vectors
import pandas as pd
from scipy.sparse import load_npz

# Parse sparse feature files into dense DataFrame
# Map malware families to binary label (1 = malware, 0 = benign)
labels = pd.read_csv("sha256_family.csv")
labels["label"] = labels["family"].apply(lambda x: 0 if x == "benign" else 1)

# Step 2: Align feature names with BankShield feature schema
# Drebin has 545K features; select the ~150 features we use:
BANKSHIELD_FEATURES = [
    "permission::READ_SMS", "permission::RECEIVE_SMS",
    "permission::BIND_ACCESSIBILITY_SERVICE",
    "api::sendTextMessage", "api::getSubscriberId",
    # ... (full list in features/bankshield_feature_schema.json)
]

# Step 3: Create train/val split (stratified by family)
from sklearn.model_selection import StratifiedShuffleSplit
sss = StratifiedShuffleSplit(n_splits=1, test_size=0.2, random_state=42)
```

**Expected contribution**: ~129K samples (5,560 malware + 123K benign) for baseline model training. Provides high-quality benign baseline to minimize false positives.

---

### 2.3 CICMaldroid 2020 — Deep Dive

**Source**: Canadian Institute for Cybersecurity — https://www.unb.ca/cic/datasets/maldroid-2020.html

**Content**: 17,341 Android malware samples collected in 2020, categorized into 5 classes:

| Category | Count | Relevance to BankShield |
|---|---|---|
| **Banking Trojans** | 1,771 | ⭐⭐⭐⭐⭐ Directly relevant |
| **SMS Malware** | 2,609 | ⭐⭐⭐⭐⭐ OTP theft vector |
| **Riskware** | 5,311 | ⭐⭐⭐ Credential stealer overlap |
| **Adware** | 4,450 | ⭐ Low relevance |
| **Benign** | 3,200 | ⭐⭐⭐ Benign baseline |

**Why it matters**: This is the **only large-scale banking trojan dataset** that is freely available. The 1,771 banking trojan samples are the core fine-tuning material for BankShield's banking-specific detection.

**Acquisition Steps**:
```bash
# Download from CIC website (requires free registration)
# Available formats: Raw APKs + pre-extracted CSV features

cicmaldroid/
├── Benign.zip
├── Banking.zip         # Priority download
├── SMS.zip             # Priority download
├── Riskware.zip
├── Adware.zip
└── CICMalDroid2020_Feature.csv   # Pre-extracted features (backup)
```

**Feature Extraction from Raw APKs**:

Since we have raw APKs, we re-extract features using our **own pipeline** — this is critical because pre-extracted features may not match BankShield's schema.

```python
# bankshield/feature_extractor.py
import androguard.misc as andro
from androguard.core.apk import APK

def extract_features(apk_path: str) -> dict:
    """Extract BankShield-schema features from raw APK."""
    apk = APK(apk_path)
    
    features = {
        # Permission features (binary flags)
        "perm_read_sms": int("READ_SMS" in apk.get_permissions()),
        "perm_receive_sms": int("RECEIVE_SMS" in apk.get_permissions()),
        "perm_accessibility": int("BIND_ACCESSIBILITY_SERVICE" in apk.get_permissions()),
        "perm_device_admin": int("BIND_DEVICE_ADMIN" in apk.get_permissions()),
        "perm_system_alert": int("SYSTEM_ALERT_WINDOW" in apk.get_permissions()),
        "perm_record_audio": int("RECORD_AUDIO" in apk.get_permissions()),
        
        # Manifest features
        "exported_receivers_count": len([r for r in apk.get_receivers() 
                                         if apk.get_element("receiver", r) is not None]),
        "min_sdk_version": int(apk.get_min_sdk_version() or 0),
        "target_sdk_version": int(apk.get_target_sdk_version() or 0),
        
        # Certificate features
        "self_signed_cert": is_self_signed(apk),
        "cert_validity_days": get_cert_validity_days(apk),
        
        # Code features (from dex analysis)
        "native_code_present": int(apk.get_libraries() != []),
        "dynamic_code_loading": int(has_dynamic_dex_loading(apk)),
        
        # Network features
        "hardcoded_ip_count": count_hardcoded_ips(apk),
        "http_urls_count": count_http_urls(apk),
        "suspicious_url_count": count_suspicious_urls(apk),
        
        # String features
        "sms_keywords_count": count_sms_keywords(apk),
        "otp_regex_present": int(has_otp_regex(apk)),
        "banking_keywords_count": count_banking_keywords(apk),
    }
    return features
```

**Fine-tuning strategy**:
1. First train Random Forest on Drebin (all families, balanced).
2. Fine-tune (re-train with higher weight) on CICMaldroid Banking + SMS classes.
3. Use **class weighting**: `{banking_trojan: 5.0, sms_malware: 4.0, benign: 1.0}` to make model highly sensitive to banking threats.

**Expected contribution**: Boosts banking trojan recall from ~78% (Drebin-only baseline) to **≥ 95%** target.

---

### 2.4 AndroZoo — Deep Dive

**Source**: University of Luxembourg — https://androzoo.uni.lu/

**Content**: 20M+ APKs, each tagged with:
- SHA256 hash
- Package name
- APK size
- Number of VirusTotal detections (`vt_detection`)
- VirusTotal scan date
- Markets (Google Play, APKPure, APKMonk, etc.)

**API Access**:
```bash
# Free API key via academic request form
# Bulk download via:
curl -O --header "apikey: YOUR_KEY" \
  "https://androzoo.uni.lu/api/download?sha256=<SHA256>&apikey=YOUR_KEY"

# Metadata CSV (5GB compressed) available at:
# https://androzoo.uni.lu/lists
```

**Usage Strategy for BankShield**:

AndroZoo is too large to use in bulk. We use it in **three targeted ways**:

**A. Fresh Malware Sampling (Weekly)**:
```python
# Filter AndroZoo metadata for high-confidence malware
import pandas as pd

androzoo = pd.read_csv("androzoo_latest.csv", 
                        usecols=["sha256", "pkg_name", "vt_detection", "markets", "dex_date"])

# High-confidence malware: detected by 10+ AV engines
fresh_malware = androzoo[
    (androzoo["vt_detection"] >= 10) &
    (androzoo["dex_date"] >= "2023-01-01")  # Recent samples
].sample(2000)   # Random sample of 2000

# Priority: banking-related packages
banking_related = androzoo[
    androzoo["pkg_name"].str.contains(
        "bank|sbi|boi|hdfc|icici|axis|kotak|canara|pnb|ubi", 
        case=False, na=False
    ) & (androzoo["vt_detection"] >= 1)
]
```

**B. Benign Baseline Expansion**:
```python
# High-quality benign APKs from Google Play (vt_detection == 0)
fresh_benign = androzoo[
    (androzoo["vt_detection"] == 0) &
    (androzoo["markets"].str.contains("play.google.com")) &
    (androzoo["dex_date"] >= "2023-01-01")
].sample(5000)
```

**C. Fake Banking App Hunter**:
```python
# Typosquatting detection: find apps mimicking bank package names
# from non-official markets
real_bank_packages = [
    "com.sbi.lotusintouch", "com.boi.boiapp",
    "com.axis.mobile", "com.hdfc.hdfcbank"
]

for pkg in real_bank_packages:
    # Find similar package names from third-party markets
    suspects = androzoo[
        androzoo["pkg_name"].str.startswith(pkg[:15]) &
        ~androzoo["markets"].str.contains("play.google.com")
    ]
    # These are high-priority samples for App Twin analysis
```

**Expected contribution**: 7,000+ additional labeled samples per month; continuous freshness.

---

### 2.5 Live Threat Intelligence Feeds

**MalwareBazaar (abuse.ch)**

Used for **daily model update triggers** and **cross-validation**:

```python
# Daily pull of new Android malware from MalwareBazaar
import requests

def pull_malwarebazaar_daily():
    response = requests.post(
        "https://mb-api.abuse.ch/api/v1/",
        data={"query": "get_file_type", "file_type": "apk", "limit": 100}
    )
    samples = response.json()["data"]
    
    for sample in samples:
        sha256 = sample["sha256_hash"]
        tags = sample["tags"]  # e.g., ["BankBot", "Anubis", "Cerberus"]
        
        # If tagged as banking malware and not in our DB → download + analyze
        if any(t in BANKING_MALWARE_FAMILIES for t in tags):
            download_and_queue(sha256, source="malwarebazaar", family=tags[0])
```

**AbuseIPDB & URLhaus**

Real-time lookups during L5 Network Diff analysis:

```python
# AbuseIPDB lookup
def check_ip_reputation(ip: str) -> dict:
    r = requests.get(
        "https://api.abuseipdb.com/api/v2/check",
        headers={"Key": ABUSEIPDB_API_KEY},
        params={"ipAddress": ip, "maxAgeInDays": 90}
    )
    return {"score": r.json()["data"]["abuseConfidenceScore"],
            "country": r.json()["data"]["countryCode"]}

# URLhaus lookup
def check_url_malicious(url: str) -> bool:
    r = requests.post(
        "https://urlhaus-api.abuse.ch/v1/url/",
        data={"url": url}
    )
    return r.json().get("query_status") == "is_online"
```

---

### 2.6 PSB Real App Reference Corpus

This is BankShield's **most critical proprietary dataset** — the ground truth reference for the App Twin Engine.

**Target PSB Apps to include (initial corpus)**:

| Bank | App Name | Package Name |
|---|---|---|
| State Bank of India | YONO SBI | `com.sbi.lotusintouch` |
| Bank of India | BOI Mobile | `com.boi.boiapp` |
| Bank of Baroda | Baroda mPassbook | `com.bobcard` |
| Canara Bank | Canara ai1 | `com.canarabank.mobility` |
| Punjab National Bank | PNB ONE | `com.pnb.mbanking` |
| Union Bank of India | Union Bank Mobile | `com.infrasoft.uboi` |
| Indian Bank | IndOASIS | `com.IndBank.mobile.IndMobileBanking` |
| Central Bank | Cent mBanking | `com.cbi.android` |
| UCO Bank | UCO mBanking Plus | `com.uco.mbanking` |
| IDBI Bank | Go Mobile+ | `com.idbi.mbanking` |

**Acquisition Protocol**:
```bash
# Method 1: ADB pull from enrolled Android device (most reliable)
# Install real app from Play Store → pull via ADB
adb shell pm list packages | grep "com.sbi"
adb shell pm path com.sbi.lotusintouch
# Output: package:/data/app/com.sbi.lotusintouch-xyz/base.apk
adb pull /data/app/com.sbi.lotusintouch-xyz/base.apk ./corpus/sbi_yono.apk

# Method 2: APKMirror (archival, version history available)
# Manually verify SHA256 against Play Store listing

# Method 3: Google Play via gplaydl (for research use)
gplaydl download com.sbi.lotusintouch
```

**Corpus Maintenance**:

```python
# psb_corpus/registry_builder.py
# When a new real app version is added to corpus, rebuild registry entry:

def build_psb_registry_entry(apk_path: str, bank_name: str) -> dict:
    apk = APK(apk_path)
    cert = extract_certificate(apk_path)
    
    return {
        "bank": bank_name,
        "package_name": apk.get_package(),
        "version_name": apk.get_androidversion_name(),
        "version_code": apk.get_androidversion_code(),
        "sha256": compute_sha256(apk_path),
        "cert_sha256_fingerprint": cert.fingerprint(hashes.SHA256()),
        "cert_issuer": cert.issuer.rfc4514_string(),
        "permissions": sorted(apk.get_permissions()),
        "exported_components": extract_exported_components(apk),
        "hardcoded_endpoints": extract_network_endpoints(apk_path),
        "resource_phash_corpus": build_phash_corpus(apk_path),
        "class_inventory": build_class_inventory(apk_path),
        "last_updated": datetime.utcnow().isoformat()
    }
```

**Registry stored at**: `twin_engine/psb_registry.json` — versioned and updated every time a PSB app releases a new version.

---

## 3. Model Training Pipeline

### 3.1 Feature Engineering

BankShield uses a **unified 52-feature vector** extracted from every APK, combining static, manifest, certificate, and behavioral features:

```python
FEATURE_SCHEMA = {
    # --- Permission Features (12 features) ---
    "perm_read_sms": "binary",
    "perm_receive_sms": "binary",
    "perm_send_sms": "binary",
    "perm_accessibility": "binary",
    "perm_device_admin": "binary",
    "perm_system_alert_window": "binary",
    "perm_record_audio": "binary",
    "perm_read_contacts": "binary",
    "perm_read_call_log": "binary",
    "perm_camera": "binary",
    "perm_get_accounts": "binary",
    "perm_use_credentials": "binary",
    
    # --- Certificate Features (5 features) ---
    "cert_self_signed": "binary",
    "cert_validity_days": "continuous",
    "cert_known_psb": "binary",
    "cert_known_malicious": "binary",
    "cert_issued_year": "ordinal",
    
    # --- Manifest Features (8 features) ---
    "exported_receivers_count": "continuous",
    "exported_services_count": "continuous",
    "exported_activities_count": "continuous",
    "sms_intent_filters": "binary",
    "call_intent_filters": "binary",
    "boot_complete_receiver": "binary",
    "min_sdk_version": "continuous",
    "target_sdk_version": "continuous",
    
    # --- Code/API Features (15 features) ---
    "uses_sms_manager": "binary",
    "uses_telephony_manager": "binary",
    "uses_dex_class_loader": "binary",
    "uses_reflection": "binary",
    "uses_crypto_obfuscation": "binary",
    "uses_accessibility_service": "binary",
    "native_library_count": "continuous",
    "class_count": "continuous",
    "new_class_ratio": "continuous",    # App Twin Engine output
    "injected_class_count": "continuous", # App Twin Engine output
    "overlay_detected": "binary",
    "keylogger_pattern": "binary",
    "c2_post_pattern": "binary",
    "webview_injection": "binary",
    "dynamic_code_loading": "binary",
    
    # --- Network Features (7 features) ---
    "hardcoded_ip_count": "continuous",
    "http_url_count": "continuous",
    "non_bank_url_count": "continuous",
    "abuseipdb_max_score": "continuous",
    "urlhaus_hits": "continuous",
    "foreign_ip_count": "continuous",
    "suspicious_domain_count": "continuous",
    
    # --- App Twin Features (5 features) ---
    "twin_cert_match": "binary",
    "twin_ui_similarity": "continuous",
    "twin_code_similarity": "continuous",
    "twin_perm_delta_count": "continuous",
    "twin_c2_endpoints_added": "continuous",
}
```

---

### 3.2 Model Architecture

BankShield uses a **stacked ensemble** of two complementary models:

```
                    ┌─────────────────┐
                    │  Feature Vector │
                    │   (52 features) │
                    └────────┬────────┘
                             │
               ┌─────────────┴──────────────┐
               ▼                            ▼
   ┌─────────────────────┐      ┌─────────────────────┐
   │   Random Forest     │      │      XGBoost        │
   │  (500 estimators)   │      │  (300 rounds, η=0.1)│
   │  Interpretable      │      │  High accuracy      │
   │  Feature importance │      │  Handles imbalance  │
   └──────────┬──────────┘      └──────────┬──────────┘
              │                            │
              └──────────┬─────────────────┘
                         ▼
             ┌───────────────────────┐
             │   Logistic Regression │
             │   Meta-Learner        │
             │   (Stacking Layer)    │
             └───────────┬───────────┘
                         ▼
               ┌─────────────────┐
               │ Risk Probability │
               │    (0.0–1.0)    │
               └─────────────────┘
```

**Why two models**?
- **Random Forest**: Excellent interpretability — provides feature importance ranking, essential for generating human-readable explanations in the GenAI layer. Robust to noisy features.
- **XGBoost**: State-of-the-art accuracy on tabular data; handles class imbalance better via `scale_pos_weight`; captures non-linear feature interactions.

---

### 3.3 Training & Fine-Tuning Procedure

**Phase 1 — Baseline Training on Drebin**:
```python
from sklearn.ensemble import RandomForestClassifier
from xgboost import XGBClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import StratifiedKFold

# Load Drebin features aligned to BankShield schema
X_drebin, y_drebin = load_drebin_aligned()  # ~129K samples

# Phase 1: Train on Drebin for broad malware baseline
rf_model = RandomForestClassifier(
    n_estimators=500,
    max_depth=20,
    class_weight="balanced",   # Handle Drebin's 5.5% malware rate
    random_state=42,
    n_jobs=-1
)

xgb_model = XGBClassifier(
    n_estimators=300,
    learning_rate=0.1,
    max_depth=6,
    scale_pos_weight=22,       # 123K benign / 5.5K malware ≈ 22
    eval_metric="auc",
    use_label_encoder=False
)

# 5-fold cross-validation
cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)
```

**Phase 2 — Fine-Tuning on CICMaldroid Banking+SMS**:
```python
# Load CICMaldroid banking-specific samples
X_banking, y_banking = load_cicmaldroid_banking()  # ~4,380 samples

# Combine with Drebin but up-weight banking samples
import numpy as np

sample_weights = np.ones(len(y_drebin))
banking_weights = np.full(len(y_banking), 5.0)  # 5x weight for banking

X_combined = np.vstack([X_drebin, X_banking])
y_combined = np.concatenate([y_drebin, y_banking])
w_combined = np.concatenate([sample_weights, banking_weights])

# Re-train with combined weighted dataset
rf_model.fit(X_combined, y_combined, sample_weight=w_combined)
xgb_model.fit(X_combined, y_combined, sample_weight=w_combined)
```

**Phase 3 — App Twin Feature Integration**:
```python
# Add App Twin Engine features (L1–L5 scores) to feature vector
# These are the most discriminative features for PSB clone detection

# Twin features dramatically improve precision on clones:
# Without twin features: Precision = 87%, Recall = 91%
# With twin features:    Precision = 97%, Recall = 96%

X_with_twin = add_twin_features(X_combined, twin_results)
rf_model.fit(X_with_twin, y_combined, sample_weight=w_combined)
```

**Phase 4 — Stacking Meta-Learner**:
```python
from sklearn.model_selection import cross_val_predict

# Generate out-of-fold predictions for stacking
rf_oof = cross_val_predict(rf_model, X_with_twin, y_combined,
                           cv=5, method="predict_proba")[:, 1]
xgb_oof = cross_val_predict(xgb_model, X_with_twin, y_combined,
                            cv=5, method="predict_proba")[:, 1]

# Train meta-learner on OOF predictions
X_meta = np.column_stack([rf_oof, xgb_oof])
meta_learner = LogisticRegression(C=0.1)
meta_learner.fit(X_meta, y_combined)
```

---

### 3.4 Evaluation & Accuracy Targets

**Evaluation test sets** (held out, never used in training):
- 20% of Drebin (stratified)
- 20% of CICMaldroid
- 50 synthetic PSB clone APKs (generated by BankShield team)
- 10 real confirmed fake banking APKs (from CERT-In advisories)

**Target Metrics**:

| Metric | Minimum Acceptable | Target |
|---|---|---|
| **Overall AUC-ROC** | 0.95 | ≥ 0.98 |
| **Banking Trojan Recall** | 92% | ≥ 96% |
| **False Positive Rate** | < 5% | < 2% |
| **PSB Clone Detection Rate** | 90% | ≥ 98% |
| **Zero-day Clone Detection** | — | ≥ 85% (via App Twin Engine) |
| **Analysis Time per APK** | < 10 min | < 5 min |

**Confusion Matrix targets** (on 1,000 banking app test set):

```
                 Predicted Benign    Predicted Malicious
Actual Benign         784                  16      ← FPR: 2%
Actual Malicious        8                 192      ← Recall: 96%
```

**SHAP Explainability**:
```python
import shap

# Generate SHAP values for model interpretability
explainer = shap.TreeExplainer(rf_model)
shap_values = explainer.shap_values(X_test)

# Top features driving a specific APK's score:
# Feature               SHAP Value
# twin_cert_match         -0.42  (no match → malicious)
# perm_read_sms           +0.31  (present → malicious)
# twin_ui_similarity      +0.28  (94% = clone → malicious)
# injected_class_count    +0.24  (3 classes → malicious)
# abuseipdb_max_score     +0.19  (98 score → malicious)
```

These SHAP values feed directly into the **GenAI narrative generation** — explaining WHY the model flagged the APK in plain English.

---

### 3.5 Continuous Learning Loop

BankShield implements a continuous learning pipeline to stay ahead of evolving attack patterns:

```
┌─────────────────────────────────────────────────────────┐
│                Continuous Learning Loop                  │
│                                                         │
│  Daily: MalwareBazaar pull → extract features          │
│    ↓                                                    │
│  If new banking sample → add to retraining queue       │
│    ↓                                                    │
│  Weekly: Retrain if queue ≥ 100 new labeled samples    │
│    ↓                                                    │
│  Validate on held-out test set (AUC must not drop)     │
│    ↓                                                    │
│  If AUC ≥ previous - 0.01 → deploy new model version  │
│    ↓                                                    │
│  Log model version + training data hash to MLflow      │
└─────────────────────────────────────────────────────────┘
```

**Model versioning**:
```bash
# All models stored with metadata
models/
├── rf_v1.0_drebin_baseline.pkl
├── rf_v1.1_cicmaldroid_finetuned.pkl
├── rf_v1.2_twin_features_added.pkl     ← current production
├── xgb_v1.2.pkl
├── meta_learner_v1.2.pkl
└── training_manifest.json             # SHA256 of all training data used
```

**Human-in-the-loop feedback**:
```python
# Security analysts can flag false positives/negatives via the dashboard
# Flagged samples are added to a "correction dataset" with weight=10.0
# This ensures analyst corrections dominate model updates

# API endpoint for analyst feedback:
# POST /api/feedback
# { "apk_sha256": "...", "analyst_verdict": "benign/malicious",
#   "analyst_notes": "..." }
```

---

## Summary: Why This Approach Achieves High Accuracy

| Challenge | Solution |
|---|---|
| Zero-day clones (no signatures) | App Twin Engine — compares to known-good reference, not known-bad DB |
| Class imbalance (few banking trojans) | CICMaldroid 5x sample weighting + `scale_pos_weight` in XGBoost |
| Model staleness | Daily MalwareBazaar feed + weekly retraining trigger |
| False positives on legitimate apps | PSB corpus ensures real PSB apps are never flagged |
| Obfuscated code evasion | Multi-level analysis: smali fallback + dynamic sandbox + network diff |
| Explainability requirement | SHAP values + GenAI narrative generation from feature importance |
| India-specific gaps | PSB corpus + CERT-In IOC integration + AbuseIPDB geo-filtering |

> **The App Twin Engine is BankShield's core moat**: it is the only component in the Indian banking security ecosystem that answers not just *whether* an APK is malicious, but *exactly how it was tampered with* — enabling forensic-grade evidence for CERT-In reporting and legal proceedings.

---

*Document Version: 1.0 | BankShield Project | Last Updated: 2026-08-05*
