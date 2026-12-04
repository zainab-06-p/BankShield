# BankShield APK Threat Intelligence Platform

## Project Analysis and Technical Report

**Prepared:** 3 December 2026
**Repository:** BankShield
**Purpose:** Detailed academic/project report based on the executable source code, tests, configuration, frontend, documentation, and the supplied IOC artifact `iocs_job-c042042025c7.json`.

> **Evidence policy.** Statements in this report are separated into: (1) implemented behavior observed in source code, (2) behavior verified by tests or focused runtime checks, and (3) capabilities that require optional external services or production data. A feature being present in the code does not automatically mean that its external dependency is running or that its detection accuracy has been measured.

---

## 1. Introduction

### 1.1 Overview

BankShield is a full-stack Android APK threat-intelligence and banking-app protection platform. It accepts an Android application package (APK), validates and fingerprints it, performs static security analysis, compares it with a registry of legitimate Indian public-sector-bank applications, enriches the result with VirusTotal reputation data, extracts a versioned feature vector, produces an ML risk verdict, generates an analyst-readable narrative, optionally writes relationships to a Neo4j knowledge graph, and creates PDF/JSON/STIX report artifacts.

The system is organized as a nine-stage workflow:

| Stage | Name | Main purpose | Current state |
|---|---|---|---|
| 1 | Intake and validation | Validate APK structure, size, ZIP integrity and hashes | Implemented and tested |
| 2 | Static analysis | Manifest, permissions, certificate and string/IOC extraction | Implemented; Apktool/JADX are optional accelerators |
| 3 | App Twin Detection | Compare a candidate with known legitimate PSB applications | Implemented; quality depends on measured registry references |
| 4 | VirusTotal | Hash-based external reputation lookup | Implemented; depends on API key/network/quota |
| 5 | Feature extraction | Normalize static/twin/dynamic evidence into a fixed vector | Implemented; current schema has 59 features |
| 6 | ML risk scoring | Stacked Random Forest + XGBoost + logistic meta-learner | Implemented; shipped v2.1 model loaded in local verification |
| 7 | GenAI narrative | Template narrative or optional local Ollama narrative | Implemented; template is the current default path |
| 8 | Knowledge graph | Persist APK, certificate, endpoint and campaign relationships in Neo4j | Implemented; optional and currently unavailable/disabled in the tested configuration |
| 9 | Report generation | PDF threat report, IOC JSON and STIX 2.1 export | Implemented and unit-tested |

The backend is written in Python using FastAPI, MongoDB/Motor/PyMongo, Celery and Redis. The frontend is a React 18 application bundled with Vite and uses D3 for graph visualization. The principal source folders are [backend/](./backend), [pipeline/](./pipeline), [frontend/](./frontend), [tests/](./tests), and [training/](./training).

At runtime, a user can upload an APK or provide a public URL. The API stores the file temporarily, validates it, computes MD5/SHA-1/SHA-256 hashes, checks MongoDB for an existing analysis, and queues a Celery job. The worker executes the analysis stages sequentially and persists the result using the APK SHA-256 as the primary deduplication key.

### 1.2 Need of the System

Banking malware and fraudulent banking clones create a special security problem:

1. **A malicious APK may look like a legitimate banking application.** Package names, icons, screens and user interfaces can be copied. A conventional malware-only signature check may miss a re-signed or modified clone.
2. **Sensitive permissions are contextual.** SMS, accessibility, overlay, contacts and device-administration permissions may be legitimate in some applications but dangerous in a banking context. BankShield combines permissions with certificate, manifest, code, UI and network evidence.
3. **Manual APK investigation is slow.** Analysts normally need to unpack the APK, inspect the manifest, examine certificates, search strings, compare code and document evidence. The pipeline automates and records these actions.
4. **Threat intelligence is distributed.** Static evidence, external reputation, model output, MITRE techniques and campaign relationships are often stored separately. BankShield creates one analysis bundle and exports it in analyst-friendly and machine-readable formats.
5. **False positives can be operationally expensive.** A real banking application should not be classified as malicious merely because it requests sensitive permissions. The current ML policy and tests explicitly guard against using permissions alone as a maliciousness verdict.
6. **Evidence must be reproducible.** Hashes, schema version, model method, fallback reason, availability masks and report artifacts make it possible to determine what was actually observed and what was unavailable.

### 1.3 Objectives

The objectives of BankShield are:

- To provide safe APK intake with content-based validation rather than trusting a filename extension.
- To calculate stable file identities using multiple cryptographic hashes.
- To perform non-executing static inspection of Android applications.
- To identify potential clones or tampered versions of known public-sector-bank applications.
- To compare certificates, manifests, permissions, class inventories, UI resources and network endpoints.
- To produce a fixed, validated and versioned numerical representation for machine learning.
- To combine a trained ML model with transparent evidence policy and explanations.
- To enrich findings with VirusTotal and MITRE ATT&CK Mobile mappings when configured.
- To generate a plain-English report for bank security staff and machine-readable IOC/STIX exports for downstream tools.
- To support campaign-level investigations through an optional graph database.
- To preserve graceful degradation: optional external services should report `DISABLED`, `UNAVAILABLE`, `NO_API_KEY`, `NOT_FOUND` or `ERROR` rather than silently claiming success.

---

## 2. Literature Review and Research Gap

### 2.1 Existing approaches

Android application security research and industry tooling generally uses several complementary approaches:

#### Static analysis

Static analysis inspects an APK without executing it. Common evidence includes AndroidManifest.xml declarations, requested permissions, exported components, intent filters, embedded strings, DEX classes, signing certificates and resource files. Static analysis is comparatively fast and safe, but it may miss runtime-generated URLs, encrypted configuration, dynamically loaded code and behavior that only occurs after user interaction.

BankShield implements this approach in [pipeline/stage2_static/](./pipeline/stage2_static). It uses Apktool and JADX when available, but has direct APK/archive fallbacks so that the absence of those command-line tools does not necessarily stop manifest and string analysis.

#### Malware reputation and multi-engine scanning

Services such as VirusTotal aggregate vendor detections and reputation metadata. This is valuable as supporting evidence, but not a complete ground truth: a new sample may be unknown, a detection may be a false positive, and zero detections do not prove that an APK is safe. BankShield treats VirusTotal as independent enrichment and its ML policy allows positive detections to escalate a verdict without allowing zero detections to downgrade an evidence-based result.

#### Signature and certificate analysis

Android signing certificates provide useful identity evidence. A certificate mismatch against a measured legitimate reference can indicate re-signing, but a certificate by itself is not a complete malware verdict. Certificate rotation, development builds, unmeasured references and incomplete registries must be handled explicitly.

#### Machine learning classification

ML models can combine many weak signals, estimate class probabilities and rank features. However, model quality depends on representative labels, family-safe data splits, calibration, prevalence and evaluation on unseen families. The repository includes a versioned feature contract, model metadata checks, training scripts and an accuracy-audit document. The audit correctly states that synthetic smoke tests and unit tests do not measure real-world detection performance.

#### Explainable AI and analyst narratives

Analysts need to know why an APK was classified as risky. BankShield exposes top feature attributions through SHAP for the ensemble path and generates a deterministic evidence-driven narrative. An optional local Ollama path can produce a richer narrative, but the system records which method actually ran.

#### Knowledge graphs and campaign analysis

Relationships between APKs, certificates, C2 addresses, domains, package names, injected classes and cloned banks can reveal infrastructure reuse. BankShield models this relationship layer in Neo4j and provides graph API routes, while also allowing per-APK local graph visualization when Neo4j is unavailable.

### 2.2 Research gap addressed by BankShield

The main gap addressed is the integration of **banking-app clone detection with broader APK threat intelligence**. Many systems focus on one of the following: generic malware signatures, isolated permission rules, external reputation, or static code scanning. BankShield attempts to combine:

`APK identity → static evidence → legitimate-app twin comparison → reputation → normalized features → ML decision → explanation → graph/report outputs`

This is useful because a re-signed clone can be suspicious even when it has no VirusTotal detection, while a legitimate banking app can request sensitive permissions without being automatically classified as malicious.

### 2.3 Remaining research gap and limitations

The integration itself does not prove detection accuracy. The repository still needs:

- A large, independently adjudicated golden dataset of legitimate banking apps, fake banking apps, generic malware, clean non-banking apps and hard negatives.
- More measured reference APKs for each PSB registry entry. A package-name match without a reference APK/certificate cannot support a full tamper measurement.
- A deployed dynamic sandbox. The twelve dynamic feature slots are intentionally zero-filled when dynamic analysis is disabled.
- Temporal and group-isolated evaluation on real APK families. The training documentation describes the correct methodology, but real-data performance claims must wait for the dataset.
- Calibration and confidence-interval reporting on production-like prevalence.
- Independent comparison with commercial and open-source baselines.
- Security hardening and operational controls before internet-facing deployment.

---

## 3. Scope of the Project

### 3.1 In-scope functionality

The current project scope includes:

- APK upload through `POST /api/apk/upload`.
- APK download from a public URL through `POST /api/apk/from-url`, with HTTP/HTTPS validation and an SSRF guard that rejects private, loopback, link-local, reserved, multicast and unspecified destinations by default.
- Size, MIME/content, ZIP integrity and mandatory APK-entry validation.
- MD5, SHA-1 and SHA-256 hashing in a streaming pass.
- MongoDB job/result persistence and SHA-256 cache reuse.
- Asynchronous Celery processing using Redis as broker/result backend.
- Static manifest, permission, certificate and string analysis.
- Five-level app-twin comparison: certificate, manifest/permission delta, code inventory, UI perceptual similarity and network endpoint differences.
- Optional VirusTotal hash reputation.
- 59-dimensional schema-v2 feature extraction with normalized ranges and explicit availability masks.
- Four risk classes: `LOW`, `MEDIUM`, `HIGH`, `CRITICAL`.
- Ensemble prediction with a transparent rule-based fallback if model artifacts cannot be loaded.
- SHAP explanation for the ensemble path.
- Deterministic template narrative and optional Ollama narrative.
- MITRE ATT&CK Mobile technique mapping.
- Optional Neo4j graph persistence and graph-query APIs.
- PDF report, IOC JSON and STIX 2.1 exports.
- React screens for dashboard, analysis, result details, graph, search and platform information.

### 3.2 Out-of-scope or not fully deployed

- A full dynamic/sandbox execution stage is not wired into the worker. `ENABLE_DYNAMIC_ANALYSIS` is false in the tested configuration and dynamic features are zero-filled.
- VirusTotal performance and API behavior cannot be guaranteed without a working external API request and valid quota.
- Neo4j campaign linking is not operational in the tested configuration; the runtime setting was false and no graph server verification was performed.
- The optional Ollama LLM is not the default execution path; the tested narrative path was the deterministic template.
- Production authentication, authorization, rate limiting, multi-tenant isolation and audit-log governance are not demonstrated by the current source review.
- The repository is not evidence that the model achieves a particular accuracy, recall, F1 score or false-positive rate on real-world APKs.

### 3.3 Users and stakeholders

- Bank SOC analysts investigating suspicious APKs.
- Mobile application security teams validating official releases.
- Fraud and threat-intelligence teams correlating campaigns.
- Incident responders needing hashes, certificates, domains, IPs and MITRE mappings.
- Researchers evaluating clone-detection and APK risk-scoring methods.
- Developers and operators running the backend worker and frontend locally.

---

## 4. Hardware/Software Requirements Specification

### 4.1 Hardware Specifications

The code does not enforce a single hardware profile, so the following is a practical engineering specification rather than a hard-coded requirement.

| Resource | Minimum for development | Recommended for analysis workloads |
|---|---:|---:|
| CPU | 4 logical cores | 8+ logical cores |
| RAM | 8 GB | 16–32 GB |
| Storage | 10 GB free plus APKs | 50+ GB SSD for APKs, decompilation and reports |
| Network | Localhost services; internet only for optional VT/API | Stable outbound HTTPS for VirusTotal and package/service administration |
| GPU | Not required | Not required for the current CPU-oriented pipeline; optional for future local AI/sandbox work |
| OS | Windows development is supported by `start.ps1`; Linux/WSL is supported by the Makefile/docs | Linux server or isolated Windows host depending on deployment policy |

Important storage considerations:

- APK uploads can be large. The runtime `.env` currently sets `APP_MAX_APK_SIZE_MB=150`; `start.ps1` overrides this to 250 MB for local Windows startup.
- Decompilation can temporarily consume several times the APK size.
- The worker cleans `apktool_out` and `jadx_out` after completion, while retaining results and report artifacts.
- Model artifacts are stored under [pipeline/stage6_ml/models/](./pipeline/stage6_ml/models/).

Security hardware guidance:

- Run APK analysis in an isolated host or VM.
- Keep the worker separate from sensitive production systems.
- Do not install or execute submitted APKs on an analyst workstation.
- Use encrypted storage and access control for uploaded APKs and reports.

### 4.2 Software Requirements Specifications (SRS)

#### Core runtime

- Python 3.11.4 was selected by the configured project virtual environment.
- FastAPI and Uvicorn for the HTTP service.
- Pydantic Settings for environment configuration.
- MongoDB for jobs, cached analysis results, VirusTotal lookups and feedback.
- Motor for async API access and PyMongo for synchronous worker access.
- Celery for asynchronous analysis jobs.
- Redis for Celery broker/result backend.
- `aiofiles` and `httpx` for streaming file and URL intake.
- `python-magic`/libmagic behavior for content-based file identification.
- Androguard and cryptography for certificate analysis.
- NumPy, scikit-learn, XGBoost and SHAP for feature validation, inference and explanations.
- ReportLab for PDF output.

#### Optional analysis/deployment software

- Apktool for decoded resources, smali and manifest output.
- JADX for reconstructed Java source.
- VirusTotal API access and API key.
- Ollama with a local model such as Mistral.
- Neo4j 5.x-compatible server for graph persistence.
- Node.js/npm for the React/Vite frontend.

#### Configuration requirements

The main configuration is in [backend/config.py](./backend/config.py) and [.env.example](./.env.example). Important values include:

| Variable group | Purpose | Current observed state |
|---|---|---|
| `MONGODB_URL`, `MONGODB_DB` | Persistence | MongoDB ping succeeded |
| `REDIS_URL`, `CELERY_*` | Queue and results | Redis ping was refused on localhost:6379 |
| `VIRUSTOTAL_*` | External reputation | Enabled/key present in local settings; not externally verified in this audit |
| `ENABLE_TWIN_ENGINE` | App twin | Enabled |
| `ENABLE_DYNAMIC_ANALYSIS` | Dynamic evidence | Disabled |
| `ENABLE_ML_SCORING` | ML | Enabled |
| `ENABLE_GENAI` | Ollama narrative | Disabled; template path used |
| `ENABLE_KNOWLEDGE_GRAPH` | Neo4j | Disabled in local runtime settings |
| `APP_UPLOAD_DIR`, `APP_WORK_DIR` | Temporary files and reports | Overridden by `start.ps1` on Windows |

#### API requirements

Implemented routes include:

- `GET /health`
- `POST /api/apk/upload`
- `POST /api/apk/from-url`
- `GET /api/jobs/{job_id}`
- `GET /api/reports/{job_id}`
- `GET /api/reports/{job_id}/pdf`
- `GET /api/reports/{job_id}/ioc`
- `POST /api/feedback`
- `GET /api/search`
- `GET /api/graph/overview`
- `GET /api/graph/apk/{sha256}`
- `GET /api/graph/campaigns`
- `GET /api/graph/campaign/{name}`
- `GET /api/graph/search`

#### Functional requirements

1. The system shall reject non-APK, corrupt or incomplete archives.
2. The system shall compute stable file hashes before analysis.
3. The system shall support cached results keyed by SHA-256.
4. The system shall record stage status and progress.
5. Optional dependencies shall degrade with explicit status values.
6. The feature vector shall have fixed order, width, finite values and range `[0, 1]`.
7. The model loader shall reject incompatible feature schema/model artifacts.
8. Reports shall identify model method, fallback state and evidence availability.
9. Generated report text shall be escaped and bounded so mined APK strings cannot break PDF generation.

#### Non-functional requirements

- **Safety:** submitted APKs are statically analyzed; execution is not part of the current worker.
- **Reliability:** best-effort stages do not unnecessarily fail the complete job.
- **Traceability:** hashes, stage outputs, schema hash, model version, timestamps and report paths are persisted.
- **Scalability:** Celery permits multiple workers, although local startup uses concurrency 1.
- **Maintainability:** stages are separated into folders with unit tests and explicit contracts.
- **Explainability:** ensemble results include SHAP top features; heuristic results are labeled uncalibrated.
- **Interoperability:** IOC JSON and STIX 2.1 support downstream threat-intelligence workflows.

---

## 5. Methodology / System Flow / Architecture / Working

### 5.1 Logical architecture

```text
React/Vite UI
      |
      v
FastAPI API  ---> MongoDB (jobs/results/cache/feedback)
      |
      +------> Redis broker/result backend ---> Celery analysis worker
                                      |
                                      v
                         Stage 1 through Stage 9 pipeline
                                      |
                +---------------------+----------------------+
                |                     |                      |
             Reports               Neo4j                 VirusTotal
          PDF/IOC/STIX        optional graph          optional enrichment
```

### 5.2 End-to-end processing flow

#### Stage 1: Intake, validation and hashing

The upload route streams the file to disk instead of holding the entire APK in memory. `ApkValidator` checks the content using byte-level MIME logic, size, ZIP integrity and required entries such as `AndroidManifest.xml` and `classes.dex`. The file is then hashed in a streaming pass. The worker adds DEX count and intake metadata.

The URL route adds scheme/hostname validation, public-address checks, redirect-following download and a size limit. This is an important control against using the URL intake as an unrestricted server-side request proxy.

#### Stage 2: Static analysis

The stage creates a work directory and attempts Apktool and JADX when installed. It then:

- Parses package name, min/target SDK, permissions, activities, services, receivers, providers, exported components and intent filters.
- Classifies permissions into risk tiers.
- Analyzes signing certificates and derives a SHA-256 fingerprint, issuer/subject, validity, self-signed status and debug-certificate indicators.
- Extracts strings and indicators such as URLs, IP addresses, OTP patterns, banking keywords, base64-like payloads and suspicious shell commands.

If Apktool/JADX are absent, direct APK/archive parsing provides a fallback, but the depth of decompiled source evidence is lower.

#### Stage 3: App Twin Detection

The app-twin engine first identifies likely legitimate references using package-name similarity, aliases, brand tokens and code identity evidence. When a reference is measured, it compares five dimensions:

1. **L1 certificate:** fingerprint/issuer mismatch and re-signing evidence.
2. **L2 manifest/permissions:** added sensitive permissions and exported components.
3. **L3 code inventory:** class additions/removals and injected classes.
4. **L4 UI:** perceptual hash and resource similarity.
5. **L5 network:** endpoints not present in the reference; suspicious endpoint heuristics.

The scorer fuses the levels into a tamper-risk score and classification. A `NO_MATCH` result means that the package was not identified as a clone of a registry app; it is not a claim that the APK is safe. A package match without a measured reference is reported as not measured.

#### Stage 4: VirusTotal enrichment

The client queries the SHA-256 file endpoint, parses engine counts and caches results in `vt_lookups`. It handles disabled mode, missing API keys, not-found hashes, rate limits and transient server failures. The stage is explicitly supporting evidence and does not gate the analysis.

#### Stage 5: Feature extraction

The current schema is **schema version 2.0 with 59 features**. It contains permission, certificate, manifest, strings/code, twin, dynamic and availability-mask features. Continuous values are normalized to `[0,1]`; binary features are validated as exactly 0 or 1. Missing twin comparisons are represented by zero values plus masks, so “not observed” is not silently interpreted as “observed and absent.” Dynamic slots are zero-filled unless a completed dynamic result is supplied.

The schema hash is persisted with each feature bundle. This prevents an old model or old cache record from silently consuming a reordered vector.

#### Stage 6: ML risk scoring

The shipped runtime model uses a two-layer stacked ensemble:

- Random Forest base model.
- XGBoost base model.
- Logistic-regression meta-learner over base probabilities.
- SHAP tree explanation for top feature contributions.

The local focused runtime check loaded model version `v2.1`, returned `method: stacked_ensemble`, and labeled its confidence as a sigmoid-calibrated probability. If model artifacts are unavailable or incompatible, the predictor falls back to a transparent rule-based scorer and records `method: rule_based`, `fallback_reason`, and uncalibrated confidence semantics.

VirusTotal positive detections can increase severity through the evidence policy; no VirusTotal detections do not independently prove safety.

#### Stage 7: narrative and MITRE mapping

The narrative builder creates executive summary, classification, findings, attack steps, MITRE techniques, recommended actions and a CERT-In note. Mapping is deterministic and based on observed evidence. If `ENABLE_GENAI=true` and Ollama is reachable, the local model can generate the narrative; otherwise the template is always available. In the verified local configuration, the narrative method was `template` and status `COMPLETED`.

#### Stage 8: knowledge graph

The graph writer can persist APK nodes and relationships to certificates, network infrastructure, package names, injected classes and campaign linkages. The API exposes overview, APK subgraph, campaign and search operations. If Neo4j is disabled or unreachable, the stage records `DISABLED` or `UNAVAILABLE`, allowing report generation to continue.

#### Stage 9: report generation

The report runner writes:

- A PDF generated by `ThreatReportPDF`.
- IOC JSON generated by `IOCExporter`.
- STIX 2.1 JSON generated by `IOCExporter`.

The PDF implementation escapes mined text and bounds cell content. This was directly covered by a unit test using malformed ReportLab markup and very long strings.

### 5.3 Frontend working

The React application provides dashboard, analyze, platform, result, graph and search routes. The analysis result view displays intake, static findings, twin levels, ML probabilities/heuristic scores, SHAP rows, narrative, graph data, downloads and analyst feedback. It distinguishes local graph data from live Neo4j and warns when tamper risk was not measured because no reference was available.

The production build completed successfully with Vite 5.4.21 and transformed 617 modules.

### 5.4 Data persistence model

MongoDB collections/indexes include:

- `jobs`: current status, progress and stage outputs.
- `analysis_results`: canonical result keyed by unique SHA-256.
- `vt_lookups`: one reputation record per SHA-256.
- `feedback`: analyst feedback indexed by APK hash and job ID.

The worker stores a unified analysis bundle containing `intake`, `static`, `twin`, `vt`, `features`, `ml`, `genai`, `graph` and `reports`.

---

## 6. Sample Code and Test Results

### 6.1 Sample: feature extraction and scoring

The following is a simplified example of the real worker contract:

```python
from backend.worker.pipeline import run_stage5_features, run_stage6_ml

features = run_stage5_features(
    {"manifest": {"package_name": "com.example.demo"}},
    {"status": "NO_MATCH"},
)

result = run_stage6_ml(features)
print(features["total_features"])      # 59
print(features["schema_version"])      # 2.0
print(result["method"])                 # stacked_ensemble or rule_based
print(result["risk_class"])             # LOW/MEDIUM/HIGH/CRITICAL
```

The actual implementation additionally validates the schema hash, vector width, finite values, range and availability masks before scoring.

### 6.2 Sample: report/IOC artifact supplied with the project

The supplied [IOC JSON artifact](C:/Users/zaina/Downloads/iocs_job-c042042025c7.json) identifies report `job-c042042025c7` for `sbi_twin.apk` and records:

- Risk score: `HIGH`.
- Tamper score: `65.0`, measured.
- Package: `com.sbi.lotusintouch`.
- MD5, SHA-1 and SHA-256 file hashes.
- One malicious certificate fingerprint.
- One malicious package name.
- MITRE technique `T1444`.
- No malicious IPs or domains in that artifact.
- VirusTotal value: `null` for that report.

This artifact is evidence of a generated result format and sample finding, not a new independent accuracy evaluation.

### 6.3 Verification performed

| Check | Result | Interpretation |
|---|---|---|
| `pytest tests/unit -q` | **167 passed, 3 warnings** | Unit-level contracts and behavior pass in the configured environment |
| `npm.cmd run build` in `frontend` | **Passed** | Production frontend bundle builds successfully |
| Focused Stage 5/6/7 runtime check | **Passed** | 59 features, schema 2.0, model v2.1 ensemble, template narrative |
| MongoDB ping | **True** | MongoDB responds on localhost:27017 |
| Redis ping | **Connection refused** | Redis/Celery queue is not currently available on localhost:6379 |
| Full `pytest -q` from repository root | **Collection error** | `tmp/upload_test.py` interprets pytest’s `-q` argument as a file path; the scoped unit suite passes |

The full-suite collection issue is a repository hygiene/test-discovery problem, not a failure of the 167 unit tests. A future cleanup should move executable scratch scripts outside pytest discovery or configure test paths explicitly.

### 6.4 What is working properly

The following are strongly supported by tests and runtime checks:

- Feature schema versioning and schema mismatch rejection.
- Fixed 59-feature vector generation and range/missingness validation.
- Stacked ensemble loading and model-contract verification.
- Rule-based fallback logic and explicit confidence semantics.
- App-twin candidate matching, no-match behavior, certificate mismatch handling, code-clone tests and five-level execution.
- Permission classification, manifest parsing, string extraction, hash calculation, certificate behavior and VirusTotal response parsing tests.
- PDF escaping/bounded output and report route behavior.
- Frontend production compilation.
- MongoDB connectivity in the current environment.

### 6.5 What is only conditionally working or not currently verified

- End-to-end upload-to-worker processing requires Redis and a Celery worker; Redis was unavailable during this verification.
- External VirusTotal lookup requires network access, a valid key and quota. Local configuration indicates it is enabled, but no live lookup was used as evidence.
- Neo4j graph persistence requires a reachable Neo4j server and is disabled in current runtime settings.
- Ollama narrative generation requires a reachable Ollama service and is disabled; the template path works.
- Apktool/JADX depth depends on those binaries being installed and discoverable on `PATH`.
- Dynamic behavior features are not measured in the current worker and therefore remain unavailable/zero-filled.
- Real-world ML accuracy is not established by the unit suite or synthetic training checks.

---

## 7. Discussion

### 7.1 Strengths

1. **Good separation of concerns.** Intake, static analysis, twin comparison, feature extraction, prediction, narrative, graphing and reporting are separate modules.
2. **Strong evidence provenance.** Hashes, timestamps, method fields, fallback reasons and schema metadata make output more interpretable.
3. **Graceful degradation.** Optional services do not automatically destroy the whole analysis. The frontend also communicates unavailable or unmeasured states.
4. **Model safety improvements.** The schema hash, feature names, model metadata and availability masks reduce the risk of silently scoring incompatible data.
5. **Legitimate-app protection.** Tests explicitly distinguish sensitive permissions from maliciousness and test genuine/reference cases.
6. **Useful operational outputs.** PDF, IOC JSON, STIX and graph APIs make results reusable beyond the web UI.
7. **Security-conscious URL intake.** The SSRF guard and streaming size limit are appropriate controls for remote URL ingestion.
8. **Report robustness.** Escaping untrusted APK-derived text before PDF rendering is an important practical safeguard.

### 7.2 Risks and weaknesses

1. **Queue dependency.** With Redis unavailable, upload jobs cannot be reliably queued even though direct unit-level stage functions work.
2. **Database dependency.** MongoDB is required for cache checks, job persistence and reports. The service correctly returns a 503 when unavailable, but local startup requires operators to run MongoDB.
3. **Registry coverage.** App-twin conclusions are bounded by the PSB registry. An unknown bank or an unmeasured reference cannot receive a complete tamper comparison.
4. **Static-only behavior.** Encrypted strings, runtime downloads, dynamic code loading and user-triggered behavior may be missed without sandbox analysis.
5. **External-service uncertainty.** VirusTotal, Ollama and Neo4j have independent availability, privacy, cost and network risks.
6. **Report confidentiality.** APKs, certificate fingerprints, URLs, package names and analyst feedback are sensitive security data and need retention/access policies.
7. **Test discovery.** The repository-root pytest command is not clean because a scratch upload script is collected. This can confuse CI and should be fixed.
8. **Configuration inconsistency.** The default settings, `.env.example`, runtime `.env` and `start.ps1` use different values for some flags/limits. Deployment configuration should be documented as one authoritative profile.
9. **No demonstrated authentication.** The reviewed API routes do not establish that upload, report, search, graph and feedback endpoints are protected for production use.
10. **Accuracy not demonstrated.** The presence of a deployed model artifact and passing model-contract tests is not equivalent to a validated detection rate.

### 7.3 Recommended improvements

- Start and health-check MongoDB, Redis and Celery as one managed deployment unit.
- Add a clean CI command such as `pytest tests/unit` or configure `testpaths = ["tests"]`.
- Add API authentication, authorization, request limits, audit logging and per-user report isolation.
- Add malware-safe file retention, encrypted storage and automatic cleanup policies.
- Implement dynamic sandboxing in an isolated VM/container and populate the 12 dynamic feature slots only with measured data.
- Expand and independently verify the PSB reference registry with versioned APKs, certificates, code inventories, UI corpora and endpoint baselines.
- Build the real golden dataset described by [docs/ml_accuracy_audit.md](./docs/ml_accuracy_audit.md) and publish group/temporal holdout metrics.
- Add integration tests using disposable MongoDB/Redis/Neo4j services.
- Add observability: stage duration, queue latency, failure counts, model version, external API status and artifact storage metrics.
- Resolve documentation drift: the current executable pipeline contains Stages 1–9 and 59 features, while some older documentation describes Stages 1–7 or a legacy 52-feature vector.

---

## 8. Conclusion and Future Scope

### 8.1 Conclusion

BankShield is a substantial and modular APK threat-intelligence prototype with a working core analysis pipeline. Its strongest verified capabilities are APK validation and hashing, static analysis contracts, app-twin comparison logic, versioned feature extraction, model loading/scoring, deterministic narrative generation, report generation, unit tests and frontend production build.

The project is especially valuable because it combines generic APK malware signals with a specific banking-app clone/tamper perspective. It also handles uncertainty more responsibly than a single binary detector: unavailable services, missing references, heuristic scores and uncalibrated fallbacks are represented explicitly.

The current system should be described as a **working research/development platform**, not as a fully validated production malware-detection service. Redis/Celery availability, optional tools, external integrations, authentication, dynamic execution and real-world model evaluation remain deployment requirements or future work.

### 8.2 Future scope

#### Short-term engineering scope

1. Repair repository-wide pytest discovery and add CI.
2. Provide Docker/Compose profiles for MongoDB, Redis, API, worker and frontend.
3. Add authenticated analyst accounts and role-based access.
4. Add resumable uploads, rate limits and robust cleanup jobs.
5. Add end-to-end tests for upload → queue → worker → report.
6. Standardize configuration and remove conflicting defaults.

#### Medium-term security-analysis scope

1. Implement dynamic sandbox execution with network interception, filesystem monitoring, SMS/OTP simulation, overlay detection, clipboard monitoring and dynamic code-load observation.
2. Add Kotlin/Java bytecode and native-library analysis.
3. Detect obfuscation, packers, encrypted configuration and suspicious reflection.
4. Add certificate-chain history and official-release verification.
5. Improve UI clone detection with version-aware screen corpora.
6. Add domain/IP reputation and passive DNS enrichment with privacy controls.

#### Long-term research scope

1. Build a reviewed golden dataset with family-safe, developer-safe and temporal splits.
2. Compare the stacked ensemble with simpler baselines and multi-modal alternatives.
3. Calibrate confidence by cohort and measure uncertainty when twin/dynamic evidence is unavailable.
4. Investigate continual learning from analyst feedback without allowing poisoned labels into production.
5. Add graph-based learning over APK/certificate/domain/campaign relationships.
6. Evaluate explainability quality with security analysts, not only numerical SHAP stability.
7. Develop a privacy-preserving deployment model for banks that keeps APKs and reports inside the organization.

---

## 9. References

### Project sources

1. [README.md](./README.md) — stated project scope, stage descriptions and repository layout.
2. [BANKSHIELD_COMPLETE_OVERVIEW.md](./BANKSHIELD_COMPLETE_OVERVIEW.md) — architecture, implementation notes and known limitations.
3. [backend/main.py](./backend/main.py) — FastAPI application entry point and lifespan.
4. [backend/api/upload.py](./backend/api/upload.py) — file/URL intake, validation, caching and queue submission.
5. [backend/worker/pipeline.py](./backend/worker/pipeline.py) — Stage 1–9 orchestration and persistence.
6. [pipeline/stage1_intake/validator.py](./pipeline/stage1_intake/validator.py) and [pipeline/stage1_intake/hasher.py](./pipeline/stage1_intake/hasher.py) — intake validation and hashes.
7. [pipeline/stage2_static/](./pipeline/stage2_static) — static APK analysis.
8. [pipeline/stage3_twin/](./pipeline/stage3_twin) — app twin detection and five-level comparison.
9. [pipeline/stage5_features/schema.py](./pipeline/stage5_features/schema.py) — versioned 59-feature schema v2.0.
10. [pipeline/stage6_ml/predictor.py](./pipeline/stage6_ml/predictor.py) — ensemble prediction, evidence policy and fallback.
11. [pipeline/stage7_genai/](./pipeline/stage7_genai) — narrative and MITRE mapping.
12. [pipeline/stage8_graph/](./pipeline/stage8_graph) — Neo4j graph writer and services.
13. [pipeline/stage9_report/](./pipeline/stage9_report) — PDF, IOC JSON and STIX output.
14. [docs/ml_accuracy_audit.md](./docs/ml_accuracy_audit.md) — dataset, split, calibration and evaluation policy.
15. [tests/unit/](./tests/unit) — executable regression and contract tests.
16. [frontend/src/](./frontend/src) — React user interface.
17. [iocs_job-c042042025c7.json](C:/Users/zaina/Downloads/iocs_job-c042042025c7.json) — supplied sample IOC artifact.

### Technical standards and external documentation

18. Android Developers, *Android application signing and app security* — https://developer.android.com/studio/publish/app-signing
19. Android Developers, *Manifest permissions and application components* — https://developer.android.com/guide/topics/manifest/manifest-intro
20. MITRE ATT&CK, *Mobile Techniques* — https://attack.mitre.org/techniques/enterprise/mobile/
21. VirusTotal API v3 documentation — https://docs.virustotal.com/reference/overview
22. STIX 2.1 specification, OASIS — https://oasis-open.github.io/cti-documentation/stix/intro
23. FastAPI documentation — https://fastapi.tiangolo.com/
24. Celery documentation — https://docs.celeryq.dev/
25. MongoDB documentation — https://www.mongodb.com/docs/
26. Neo4j documentation — https://neo4j.com/docs/
27. scikit-learn documentation on grouped cross-validation and calibration — https://scikit-learn.org/stable/modules/cross_validation.html

---

## Final implementation status summary

| Area | Status |
|---|---|
| Core static pipeline | Working and unit-tested |
| ML contract/inference | Working locally with shipped v2.1 artifacts |
| Frontend compilation | Working |
| MongoDB | Reachable in verification environment |
| Redis/Celery end-to-end queue | Not currently available; requires Redis startup |
| VirusTotal live enrichment | Configured, not live-verified in this audit |
| Ollama narrative | Optional; template fallback verified |
| Neo4j graph persistence | Optional; disabled/not verified in current environment |
| Dynamic sandbox | Future/incomplete integration |
| Production readiness | Requires security hardening, service orchestration and real-data evaluation |
