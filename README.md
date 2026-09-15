# BankShield — APK Threat Intelligence Platform

> **Implemented scope: Stages 1–7 — Intake & Validation, Static Analysis, App Twin Detection, VirusTotal Lookup, Feature Extraction, ML Risk Scoring, GenAI Narrative**
>
> BankShield processes suspicious Android APKs through nine automated stages and
> produces risk scores, tampering maps, CERT-In-ready PDF reports, and IOC exports.
> This repository currently implements **Stage 1 (APK Intake & Validation)**,
> **Stage 2 (Static Analysis)**, **Stage 3 (App Twin Detection Engine)**,
> **Stage 4 (VirusTotal Reputation Lookup)**, **Stage 5 (Feature Extraction &
> Normalization)**, **Stage 6 (ML Risk Scoring)** and **Stage 7 (GenAI
> Narrative)** end to end, plus the backend/API/worker skeleton it needs to run,
> with **MongoDB** as the datastore (instead of the PostgreSQL referenced in the
> design guide).

---

## What Stages 1–7 Do

Every APK entering the pipeline is:

1. **Validated** as a genuine, non-corrupted APK — checked with `libmagic`
   (byte-level MIME sniffing, never the filename extension), a hard 150 MB size
   limit, ZIP integrity (`testzip`), and presence of the mandatory
   `AndroidManifest.xml` + `classes.dex` entries.
2. **Hashed** — MD5, SHA-1, and SHA-256 computed in a single streaming pass.
3. **Cache-checked** — if the APK's SHA-256 was analyzed before, the cached
   result is returned immediately; no redundant re-analysis.
4. **Statically analyzed** (Stage 2) — without executing the APK:
   - **Decompiled** with Apktool (smali + resources + decoded manifest) and JADX
     (reconstructed Java sources, used by later stages).
   - **Manifest parsed** — package, SDK levels, permissions, components,
     exported-component attack surface, intent filters, and app flags.
   - **Permissions classified** by risk tier (CRITICAL/HIGH/MEDIUM/LOW).
   - **Certificate analyzed** — SHA-256 fingerprint, issuer/subject, validity,
     self-signed / debug-cert detection via `androguard` + `cryptography`.
   - **Strings mined** from smali — IPs, URLs, phone numbers, OTP patterns,
     base64 payloads, banking keywords, and suspicious shell commands.
5. **Compared against real PSB apps** (Stage 3) — the App Twin Engine inverts
   signature-based detection: instead of "is this app known-bad?", it asks
   *"how different is this from the known-good bank app, and where were the
   changes injected?"*. Five comparison levels run against the PSB reference
   registry and are fused into a tamper-risk score:
   - **L1** — signing certificate fingerprint/issuer (re-signing = tampering)
   - **L2** — manifest & permission delta (injected SMS/overlay permissions)
   - **L3** — code class-inventory diff (injected classes)
   - **L4** — UI perceptual hashing (visual cloning evidence)
   - **L5** — network endpoint diff (injected C2/phishing endpoints, +10 bonus)
   - Weighted fusion → `tamper_risk_score` (0–100) + risk classification.
6. **Checked against VirusTotal** (Stage 4) — the APK's SHA-256 is looked up on
   the VirusTotal v3 API and the vendor-engine detection summary recorded:
   - `malicious_count` / `total_engines` / `detection_ratio` (e.g. 43/72)
   - suspicious/harmless/undetected counts, reputation score, threat label
   - top flagged engines and submission/analysis dates
   - Results cached in the `vt_lookups` collection so repeat analyses don't
     burn API quota; 429/5xx responses retry with exponential backoff
   - Missing API key or an API error never fails the job — recorded as
     `DISABLED` / `NO_API_KEY` / `ERROR` instead.
7. **Reduced to a normalized 52-feature vector** (Stage 5) — the outputs of
   Stages 2, 3 and 4 are folded into a single numerical vector the ML scoring
   engine (Stage 6) will consume:
   - **12 permission** features (READ_SMS, RECEIVE_SMS, SEND_SMS,
     Accessibility, Device Admin, SYSTEM_ALERT_WINDOW, audio, contacts, call
     log, camera, accounts, boot receiver)
   - **5 certificate** features (self-signed, validity, debug cert, unknown /
     non-PSB cert — derived from the L1 twin match, days since issued)
   - **8 manifest** features (exported component counts, SMS/BOOT intent
     filters, allow-backup, min/target SDK)
   - **8 string/code** features (IP, URL, OTP, banking-keyword, shell-command,
     base64 counts + URL/IP presence flags)
   - **7 app-twin** features (match status, UI similarity, L1 cert score,
     injected critical permissions, injected classes, C2 servers, visual-clone
     classification)
   - **12 dynamic** features (sandbox behavior — zero-filled until the dynamic
     stage is deployed)
   - Every value is normalized to `[0, 1]`, validated for shape/finiteness/range
     and persisted as `features` on the job and the cached analysis result.
8. **Scored by the ML risk engine** (Stage 6) — the 52-feature vector is passed
   to a two-layer stacked ensemble (RandomForest + XGBoost base models fused by
   a logistic-regression meta-learner) that returns a four-class risk verdict
   plus calibrated probabilities and a SHAP feature-attribution breakdown:
   - `risk_class` — `LOW` / `MEDIUM` / `HIGH` / `CRITICAL`
   - `confidence` + per-class `probabilities`
   - `explanation` — top features that pushed the app toward its class
   - If the trained artifacts are missing the scorer degrades gracefully to a
      transparent rule-based heuristic (`method: "rule_based"`) instead of
      failing the job.
9. **Explained in plain English** (Stage 7) — a GenAI narrative layer turns the
   structured Stages 1–6 output into a threat report a non-technical bank
   security officer can act on, plus formal MITRE ATT&CK Mobile technique
   mappings:
   - `narrative` — Executive Summary, Threat Classification, Key Findings,
     How the Attack Works, MITRE techniques, Recommended Actions, CERT-In note
   - `mitre_techniques` — de-duplicated technique IDs (e.g. `T1412` Capture SMS
     Messages, `T1437` Application Layer Protocol) mapped deterministically
     from the observed permissions, certificate, twin and C2 evidence
   - Generated by a local **Ollama** model when `ENABLE_GENAI=true` and
     reachable (`method: "ollama"`); otherwise a deterministic, evidence-driven
     template is used (`method: "template"`) so the report never depends on an
     external service — `method` / `fallback_reason` disclose which path ran.

### Stage 1 output schema

```json
{
  "stage": "INTAKE",
  "status": "PASSED",
  "file_name": "BOI_Update.apk",
  "md5": "5f4dcc3b5aa765d61d8327de...",
  "sha1": "da39a3ee5e6b4b0d3255bfef...",
  "sha256": "a1b2c3d4e5f6...",
  "file_size_bytes": 14728493,
  "dex_count": 2,
  "cache_hit": false,
  "job_id": "job-2024-1203-0047",
  "queued_at": "2024-12-03T14:20:01Z"
}
```

### Stage 2 output schema (persisted under `static`)

```json
{
  "static": {
    "manifest": { "package_name": "...", "min_sdk": 21, "permissions": [], "exported_components": [] },
    "permissions": { "CRITICAL": [], "HIGH": [], "risk_summary": { "overall_risk": "MEDIUM" } },
    "certificate": { "sha256_fingerprint": "42:20:3F:...", "is_self_signed": true },
    "strings": { "total_strings_scanned": 15042, "findings": { "url_http": [] } }
  }
}
```

### Stage 3 output schema (persisted under `twin`)

```json
{
  "twin": {
    "status": "MATCHED",
    "matched_real_app": "BOI Mobile (com.bankofindia.BOIMobile)",
    "tamper_risk_score": 57.2,
    "risk_classification": "MEDIUM",
    "twin_similarity_score": 94.2,
    "c2_confirmed": true,
    "c2_servers": ["185.22.33.44"],
    "injected_classes": ["com.evil.SmsInterceptor"],
    "levels": { "L1": { "...": "..." }, "L2": {}, "L3": {}, "L4": {}, "L5": {} }
  }
}
```

When no PSB app resembles the suspicious APK, the engine returns
`{"status": "NO_MATCH", "tamper_risk_score": 0}`.

### Stage 4 output schema (persisted under `vt`)

```json
{
  "vt": {
    "status": "COMPLETED",
    "sha256": "a1b2c3d4e5f6...",
    "malicious_count": 43,
    "suspicious_count": 5,
    "harmless_count": 0,
    "undetected_count": 24,
    "total_engines": 72,
    "detection_ratio": 0.5972,
    "reputation": -73,
    "threat_label": "trojan.android/cerberus",
    "top_flagged_engines": [
      { "engine": "Fortinet", "category": "malicious", "result": "Android/Agent.ABX!tr" }
    ],
    "first_submission_date": "2023-11-14T22:13:20+00:00",
    "last_analysis_date": "2024-03-09T12:00:00+00:00",
    "last_analysis_stats": { "malicious": 43, "suspicious": 5, "undetected": 24, "timeout": 0, "harmless": 0, "total": 72 },
    "looked_up_at": "2026-08-13T10:00:00+00:00",
    "cached": false
  }
}
```

### Stage 5 output schema (persisted under `features`)

```json
{
  "features": {
    "status": "COMPLETED",
    "total_features": 52,
    "feature_names": [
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
    ],
    "feature_vector": [0.0, 0.0, 1.0, 1.0, 0.0, 1.0, 0.0, 0.0, 1.0,
                       0.0, 0.0, 0.0, 1.0, 0.01, 1.0, 1.0, 0.025,
                       0.1, 0.2, 0.0, 1.0, 0.0, 1.0, 0.571, 0.914,
                       0.0, 0.05, 1.0, 0.05, 0.4, 0.0, 1.0, 0.0,
                       1.0, 0.942, 1.0, 0.2, 0.1, 0.4, 1.0,
                       0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0],
    "extracted_at": "2026-08-13T10:00:00+00:00"
  }
}
```

Non-authoritative outcomes are recorded instead of failing the job:
`DISABLED` (feature flag off), `NO_API_KEY` (key not configured),
`NOT_FOUND` (hash unknown to VirusTotal), `CACHE_HIT` (replayed from the
local `vt_lookups` cache), `RATE_LIMITED` / `ERROR` (transient API issues).

### Stage 6 output schema (persisted under `ml`)

```json
{
  "ml": {
    "status": "COMPLETED",
    "risk_class": "HIGH",
    "confidence": 0.9226,
    "probabilities": { "LOW": 0.0042, "MEDIUM": 0.0571, "HIGH": 0.9226, "CRITICAL": 0.0161 },
    "method": "stacked_ensemble",
    "model_version": "v1.2",
    "explanation": {
      "method": "shap_tree",
      "model_version": "v1.2",
      "predicted_class": "HIGH",
      "base_value": 0.3412,
      "top_features": [
        { "feature": "perm_read_sms", "contribution": 0.4812 },
        { "feature": "str_otp_regex", "contribution": 0.2031 },
        { "feature": "twin_cert_score", "contribution": 0.1194 }
      ]
    },
    "scored_at": "2026-08-13T10:00:00+00:00"
  }
}
```

When the trained ensemble is unavailable (fresh clone without artifacts) the
scorer falls back to the rule-based heuristic and adds a `fallback_reason`; the
`method` field tells consumers which path produced the verdict.

### Stage 7 output schema (persisted under `genai`)

```json
{
  "genai": {
    "stage": "GENAI_NARRATIVE",
    "status": "COMPLETED",
    "method": "template",
    "model_used": null,
    "narrative": "EXECUTIVE SUMMARY\nThe application 'com.boi.mobile.ota' was classified as CRITICAL risk ...",
    "mitre_techniques": [
      { "id": "T1412", "name": "Capture SMS Messages", "tactic": "Collection" },
      { "id": "T1444", "name": "Masquerade as Legitimate Application", "tactic": "Defense Evasion" },
      { "id": "T1437", "name": "Application Layer Protocol", "tactic": "Command and Control" }
    ],
    "generation_time_seconds": 0.014,
    "fallback_reason": "ollama_unreachable"
  }
}
```

`method` is `"ollama"` when the narrative came from a local LLM
(`ENABLE_GENAI=true` + `OLLAMA_*` settings, Ollama reachable) and `"template"`
when the deterministic evidence-driven builder was used; `model_used` names the
LLM and `fallback_reason` explains any Ollama path that did not complete. The
MITRE mapping is always deterministic (`pipeline/stage7_genai/mitre_mapper.py`).

---

## Repository Layout

```
bankshield/
├── .env.example                  # Environment variable template
├── .gitignore
├── docker-compose.yml            # MongoDB + Redis (optional container option)
├── Makefile                      # Convenience commands
├── README.md
├── backend/                      # FastAPI application
│   ├── Dockerfile
│   ├── requirements.txt
│   ├── main.py                   # FastAPI app entry point
│   ├── config.py                 # Settings from environment (pydantic-settings)
│   ├── database.py               # MongoDB connection (Motor async + PyMongo sync)
│   ├── redis_client.py           # Redis connection (Celery broker)
│   ├── api/                      # Route handlers
│   │   ├── upload.py             # POST /api/apk/upload
│   │   ├── jobs.py               # GET /api/jobs/{job_id}
│   │   ├── reports.py            # GET /api/reports/{job_id}
│   │   ├── search.py             # GET /api/search (stub — later stage)
│   │   ├── feedback.py           # POST /api/feedback (stub — later stage)
│   │   └── health.py             # GET /health
│   ├── models/                   # MongoDB collection wrappers
│   │   ├── apk_job.py            # jobs collection
│   │   └── analysis_result.py    # analysis_results collection (SHA-256 key)
│   ├── schemas/                  # Pydantic request/response schemas
│   └── worker/                   # Celery async worker
│       ├── celery_app.py
│       ├── pipeline.py           # Stages 1–7 orchestration + cache check
│       └── tasks.py              # Celery task definitions
├── pipeline/                     # Core analysis pipeline
│   ├── stage1_intake/
│   │   ├── validator.py          # APK format validation
│   │   └── hasher.py             # MD5/SHA1/SHA256 computation
│   └── stage2_static/
│       ├── decompiler.py         # Apktool + JADX wrappers
│       ├── manifest_parser.py    # AndroidManifest.xml parsing
│       ├── permission_analyzer.py# Permission risk classification
│       ├── cert_analyzer.py      # Signing certificate analysis
│       └── string_extractor.py   # Smali string/IOC mining
│   └── stage3_twin/              # App Twin Detection Engine
│       ├── engine.py             # AppTwinEngine orchestrator
│       ├── cert_comparator.py    # L1 — certificate comparison
│       ├── manifest_diff.py      # L2 — manifest & permission delta
│       ├── code_diff.py          # L3 — class inventory diff
│       ├── ui_comparator.py      # L4 — UI perceptual hashing
│       ├── network_diff.py       # L5 — network endpoint diff
│       ├── scorer.py             # Weighted fusion + tamper report
│       └── psb_registry.json     # Reference PSB app registry
│   └── stage4_vt/                # VirusTotal reputation lookup
│       ├── vt_client.py          # Sync httpx client, retry/backoff, caching
│       └── __init__.py
│   └── stage5_features/          # Feature Extraction & Normalization
│       ├── extractor.py          # 52-feature vector builder + validator
│       └── __init__.py
│   └── stage6_ml/                # ML Risk Scoring engine
│       ├── predictor.py          # Stacked ensemble + rule-based fallback
│       ├── explainer.py          # SHAP TreeExplainer attribution
│       ├── __init__.py
│       └── models/               # Shipped trained artifacts (v1.2)
│   └── stage7_genai/             # GenAI narrative layer
│       ├── narrative.py          # Evidence bundle + template + orchestrator
│       ├── prompt_builder.py     # LLM prompt (grounded in evidence)
│       ├── mitre_mapper.py       # Deterministic MITRE ATT&CK Mobile mapping
│       ├── ollama_client.py      # Async Ollama REST client
│       └── __init__.py
├── training/                     # Stage 6 model training
│   ├── stage6_dataset.py         # Benchmark generator (8 scenario families)
│   ├── train_stage6_models.py    # Stack trainer + quality gates
│   └── data/                     # Reproducible benchmark (git-ignored)
├── scripts/
│   └── setup_dev.sh              # One-shot WSL2 environment setup
└── tests/
    └── unit/                     # Unit tests (validator, hasher, cache, stages 2–6)
```

---

## Prerequisites

- Windows with **WSL2** and an **Ubuntu 22.04** distro (`wsl -l -v`)
- The guide recommends Ubuntu 22.04 LTS; the setup script auto-detects WSL.

## Setup (WSL2)

From PowerShell, run:

```powershell
wsl -d Ubuntu -- bash -lc "cd '/mnt/d/New folder/BankShield' && bash scripts/setup_dev.sh"
```

This installs `libmagic`, MongoDB 7.0, Redis, **OpenJDK 11, Apktool, JADX**,
a Python venv (at `~/.venvs/bankshield`, on the native WSL filesystem for
speed), and the backend dependencies — then starts `mongod` and `redis-server`.

## Run

Inside WSL:

```bash
cd /mnt/d/New folder/BankShield
source ~/.venvs/bankshield/bin/activate

make api        # FastAPI on http://localhost:8000
make worker     # Celery worker on the "analysis" queue
```

### Verify

```bash
curl http://localhost:8000/health
# {"status":"OK","mongo":"OK","redis":"OK"}
```

### Try an upload

```bash
curl -F "file=@your_sample.apk" http://localhost:8000/api/apk/upload
# {"job_id":"job-...","status":"QUEUED","sha256":"...","cache_hit":false}

curl http://localhost:8000/api/jobs/job-xxx
```

Re-uploading the same APK returns `"cache_hit": true` with the cached intake.

---

## API Reference (Stages 1–7)

| Method | Path                   | Description                                      |
|--------|------------------------|--------------------------------------------------|
| POST   | `/api/apk/upload`      | Upload + validate + hash + cache-check an APK    |
| GET    | `/api/jobs/{job_id}`   | Poll job status (QUEUED/PROCESSING/COMPLETED)    |
| GET    | `/api/reports/{job_id}`| Fetch intake + static + twin + VT + features + ML + GenAI |
| GET    | `/health`              | MongoDB + Redis liveness                         |

---

## Tests

```bash
make test
```

Covers: APK validation edge cases (missing entries, bad MIME, oversized, corrupt
ZIP), hashing correctness, the SHA-256 cache check, Stage 2 static analysis
(manifest parsing, permission classification, certificate fingerprinting, smali
string mining), Stage 3 app-twin detection (candidate identification,
certificate comparison, manifest diff, code diff, network diff, weighted
scoring), Stage 4 VirusTotal lookup (response parsing, retry/backoff,
rate-limit handling, caching, feature-flag gating), Stage 5 feature
extraction (52-value vector shape, `[0,1]` normalization, NaN/range
validation, per-group feature mapping, dynamic-feature zero-fill, and a
malicious-clone end-to-end profile), and Stage 6 (benchmark generator shape
and determinism, risk-bucket semantics, ensemble loading, LOW/CRITICAL
prediction, shape/range validation, and the rule-based fallback), plus Stage 7
(MITRE technique mapping/deduplication, evidence extraction, template-narrative
sections, and the Ollama-vs-template fallback paths).

## Notes / Design Decisions

- **MongoDB** replaces PostgreSQL from the original guide; collections `jobs`,
  `analysis_results`, and `vt_lookups` carry the Stage 1–4 data with unique
  indexes on `job_id` and `sha256`.
- **Motor** (async) drives FastAPI endpoints; **PyMongo** (sync) drives Celery
  worker tasks. Both share the same database via `backend/database.py`.
- **Stage 2 tooling** — Apktool (smali/resources/manifest), JADX (Java source,
  consumed by Stage 3), `androguard` (certificate parsing), `cryptography`
  (X.509 fingerprinting). The worker requires `apktool` and `jadx` on `PATH`.
- **Stage 3 registry** — `pipeline/stage3_twin/psb_registry.json` holds the
  reference PSB apps (public package names + official endpoints). The measured
  fields (cert fingerprints, class inventory, resource pHash corpus, `apk_path`)
  are placeholders and must be filled from the official bank APKs; until then
  L1/L3/L4 return `NO_REFERENCE` and L2/L5 still detect manifest/network
  tampering. External reputation lookups (AbuseIPDB/URLhaus/WHOIS) in L5 are
  stubbed behind local heuristics.
- **Stage 4 VirusTotal** — `pipeline/stage4_vt/vt_client.py` is a sync httpx
  client with exponential backoff on 429/5xx, a MongoDB-backed cache
  (`vt_lookups`, 30-day TTL by default) and graceful degradation. Set
  `VIRUSTOTAL_API_KEY` and `VIRUSTOTAL_ENABLED=true` in `.env` to activate.
  The final verdict combiner that fuses the `vt` signal with the twin score and
  the ML probability arrives in Stage 6 (after Stage 5 builds its feature
  vector).
- **Stage 5 feature extraction** — `pipeline/stage5_features/extractor.py`
  folds Stages 2–4 into the 52-feature vector (see "What Stages 1–7 Do");
  `FEATURE_NAMES` keeps the vector self-describing for the SHAP explainer. The
  dynamic feature slots are zero-filled until the sandbox stage lands, and
  every output passes `validate_feature_vector` (shape, finiteness, `[0,1]`
  range) before it is persisted under `features` on `jobs` /
  `analysis_results`.
- **Stage 6 ML scoring** — `pipeline/stage6_ml/predictor.py` loads the stacked
  ensemble shipped under `pipeline/stage6_ml/models/` (RF + XGB + logistic
  meta-learner) and maps the 52-feature vector to `LOW`/`MEDIUM`/`HIGH`/
  `CRITICAL` with per-class probabilities; `explainer.py` adds a SHAP
  TreeExplainer breakdown. The ensemble is trained by
  `training/train_stage6_models.py` on a synthetic-but-semantically-faithful
  benchmark (`training/stage6_dataset.py`, 8 scenario families × 4 risk
  classes, reproducible via a fixed seed). Measured held-out accuracy is
  **≈95.4% overall with every scenario family ≥90%**; the trainer's quality
  gates refuse to promote an ensemble that fails them. **This is a benchmark,
  not real-world ground truth** — replace it with an analyst-labelled Golden
  Set of real APKs and re-train to measure true accuracy. When the artifacts
  are absent, the scorer falls back to a documented weighted-sum heuristic
  (`method: "rule_based"`). Toggle with `ENABLE_ML_SCORING` in `.env`.
- **Stage 7 GenAI narrative** — `pipeline/stage7_genai/narrative.py` always
  produces a plain-English threat report from the Stages 1–6 evidence bundle.
  With `ENABLE_GENAI=true` (and Ollama running at `OLLAMA_BASE_URL` with the
  `OLLAMA_MODEL` pulled) the text comes from the LLM via
  `ollama_client.py`; otherwise, or if Ollama is unreachable, a deterministic
  template narrative (`build_template_narrative`) grounded strictly in the
  observed evidence is used — the stage never fails a job over the LLM.
  `mitre_mapper.py` maps observed behaviours to MITRE ATT&CK Mobile technique
  IDs deterministically (no LLM involved), and `prompt_builder.py` grounds the
  LLM prompt in those facts plus the SHAP top factors. Both `method` and
  `fallback_reason` are persisted for transparency.
- **Celery `sys.path` quirk** — the console script removes the CWD from
  `sys.path` after resolving `-A backend.worker.celery_app`, so `pipeline.py`
  re-inserts the project root defensively; `make worker` also sets `PYTHONPATH=.`.
- Decompiled output is cleaned up after each job (only the APK + results persist).
- Stages 8–9 (knowledge graph, reporting) are declared in the pipeline but not
  yet wired in.
# BankShield
