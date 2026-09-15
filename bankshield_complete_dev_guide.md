# BankShield — Complete End-to-End Development Guide

> **Scope**: Exhaustive technical specification and implementation guide for every component of the BankShield APK Threat Intelligence Platform — from environment setup to production deployment. No prior knowledge of any component is assumed.

---

## Table of Contents

### Part 1 — Foundation & Analysis Pipeline (Stages 1–4)
1. [Project Overview & Repository Structure](#1-project-overview--repository-structure)
2. [Development Environment Setup](#2-development-environment-setup)
3. [Stage 1 — APK Intake & Validation](#3-stage-1--apk-intake--validation)
4. [Stage 2 — Static Analysis](#4-stage-2--static-analysis)
5. [Stage 3 — App Twin Detection Engine](#5-stage-3--app-twin-detection-engine)
6. [Stage 4 — Dynamic Sandbox Analysis](#6-stage-4--dynamic-sandbox-analysis)

### Part 2 — Intelligence & Reporting (Stages 5–9)
7. [Stage 5 — Feature Extraction & Normalization](#7-stage-5--feature-extraction--normalization)
8. [Stage 6 — ML Scoring Engine](#8-stage-6--ml-scoring-engine)
9. [Stage 7 — GenAI Narrative Layer](#9-stage-7--genai-narrative-layer)
10. [Stage 8 — Knowledge Graph (Neo4j)](#10-stage-8--knowledge-graph-neo4j)
11. [Stage 9 — Report Generation](#11-stage-9--report-generation)

### Part 3 — Platform Layer
12. [Backend API (FastAPI)](#12-backend-api-fastapi)
13. [Frontend Dashboard (React.js)](#13-frontend-dashboard-reactjs)
14. [Docker Compose Deployment](#14-docker-compose-deployment)
15. [Testing Strategy](#15-testing-strategy)
16. [Security Hardening](#16-security-hardening)
17. [Operational Runbooks](#17-operational-runbooks)

---

## 1. Project Overview & Repository Structure

### 1.1 What BankShield Does

BankShield is an **APK Threat Intelligence Platform** purpose-built for Indian Public Sector Banks (PSBs). It processes a suspicious Android APK through nine automated stages and produces:
- A **risk score** (0–100) with classification (LOW / MEDIUM / HIGH / CRITICAL)
- A **tampering map** showing exactly which code was injected
- A **PDF threat report** ready for submission to CERT-In
- **IOC exports** (JSON/STIX) for SIEM integration
- **Knowledge graph linkage** to fraud campaigns and attacker infrastructure

**End-to-end processing time target**: < 5 minutes per APK.

### 1.2 Full Repository Structure

```
bankshield/
│
├── .env.example                    # Environment variable template
├── .gitignore
├── docker-compose.yml              # Full stack orchestration
├── docker-compose.dev.yml          # Dev overrides (hot reload, debug ports)
├── Makefile                        # Convenience commands
├── README.md
│
├── backend/                        # FastAPI application
│   ├── Dockerfile
│   ├── requirements.txt
│   ├── main.py                     # FastAPI app entry point
│   ├── config.py                   # Settings from environment
│   ├── database.py                 # PostgreSQL connection (SQLAlchemy)
│   ├── redis_client.py             # Redis connection + queue helpers
│   │
│   ├── api/                        # Route handlers
│   │   ├── __init__.py
│   │   ├── upload.py               # POST /api/apk/upload
│   │   ├── jobs.py                 # GET /api/jobs/{job_id}
│   │   ├── reports.py              # GET /api/reports/{job_id}
│   │   ├── search.py               # GET /api/search
│   │   ├── feedback.py             # POST /api/feedback
│   │   └── health.py               # GET /health
│   │
│   ├── models/                     # SQLAlchemy ORM models
│   │   ├── apk_job.py
│   │   ├── analysis_result.py
│   │   └── feedback.py
│   │
│   ├── schemas/                    # Pydantic request/response schemas
│   │   ├── upload.py
│   │   ├── job_status.py
│   │   └── report.py
│   │
│   └── worker/                     # Celery async worker
│       ├── celery_app.py
│       ├── pipeline.py             # Orchestrates all 9 stages
│       └── tasks.py                # Celery task definitions
│
├── pipeline/                       # Core analysis pipeline
│   ├── __init__.py
│   ├── stage1_intake/
│   │   ├── __init__.py
│   │   ├── validator.py            # APK format validation
│   │   └── hasher.py               # MD5/SHA256 computation
│   │
│   ├── stage2_static/
│   │   ├── __init__.py
│   │   ├── decompiler.py           # Apktool + JADX wrappers
│   │   ├── manifest_parser.py      # AndroidManifest.xml analysis
│   │   ├── permission_analyzer.py  # Permission risk classification
│   │   ├── string_extractor.py     # Hardcoded string mining
│   │   └── cert_analyzer.py        # Certificate parsing + validation
│   │
│   ├── stage3_twin/
│   │   ├── __init__.py
│   │   ├── engine.py               # Main twin engine orchestrator
│   │   ├── cert_comparator.py      # L1 certificate comparison
│   │   ├── manifest_diff.py        # L2 manifest diff
│   │   ├── code_diff.py            # L3 AST-level code diff
│   │   ├── ui_comparator.py        # L4 perceptual UI hashing
│   │   ├── network_diff.py         # L5 network endpoint diff
│   │   ├── scorer.py               # Weighted fusion + tamper report
│   │   └── psb_registry.json       # Real PSB app reference corpus
│   │
│   ├── stage4_dynamic/
│   │   ├── __init__.py
│   │   ├── mobsf_client.py         # MobSF REST API wrapper
│   │   ├── sandbox_runner.py       # Upload → analyze → fetch results
│   │   └── behavior_parser.py      # Parse MobSF JSON into BankShield schema
│   │
│   ├── stage5_features/
│   │   ├── __init__.py
│   │   └── extractor.py            # Unified 52-feature vector builder
│   │
│   ├── stage6_ml/
│   │   ├── __init__.py
│   │   ├── predictor.py            # Load models + run inference
│   │   ├── explainer.py            # SHAP value generation
│   │   └── models/
│   │       ├── rf_v1.2.pkl
│   │       ├── xgb_v1.2.pkl
│   │       └── meta_learner_v1.2.pkl
│   │
│   ├── stage7_genai/
│   │   ├── __init__.py
│   │   ├── ollama_client.py        # Ollama REST API wrapper
│   │   ├── prompt_builder.py       # Structured prompt construction
│   │   └── mitre_mapper.py         # MITRE ATT&CK technique mapping
│   │
│   ├── stage8_graph/
│   │   ├── __init__.py
│   │   ├── neo4j_client.py         # Neo4j driver wrapper
│   │   ├── graph_writer.py         # Write APK nodes + relationships
│   │   └── graph_reader.py         # Query campaign linkages
│   │
│   └── stage9_report/
│       ├── __init__.py
│       ├── pdf_generator.py        # ReportLab PDF builder
│       ├── ioc_exporter.py         # JSON + STIX IOC export
│       └── templates/
│           ├── report_template.html
│           └── bankshield_logo.png
│
├── frontend/                       # React.js dashboard
│   ├── Dockerfile
│   ├── package.json
│   ├── vite.config.js
│   ├── index.html
│   └── src/
│       ├── main.jsx
│       ├── App.jsx
│       ├── index.css
│       ├── components/
│       │   ├── UploadZone.jsx
│       │   ├── JobStatusPoller.jsx
│       │   ├── RiskScoreDial.jsx
│       │   ├── TamperMap.jsx
│       │   ├── GraphVisualization.jsx
│       │   ├── PermissionBadges.jsx
│       │   ├── IocTable.jsx
│       │   └── ReportDownloader.jsx
│       ├── pages/
│       │   ├── Dashboard.jsx
│       │   ├── AnalysisResult.jsx
│       │   ├── Search.jsx
│       │   └── Settings.jsx
│       ├── hooks/
│       │   ├── useJobPoller.js
│       │   └── useGraphData.js
│       └── utils/
│           ├── api.js
│           └── riskColors.js
│
├── training/                       # Offline model training scripts
│   ├── requirements-training.txt
│   ├── 01_prepare_drebin.py
│   ├── 02_prepare_cicmaldroid.py
│   ├── 03_augment_androzoo.py
│   ├── 04_train_baseline.py
│   ├── 05_finetune_banking.py
│   ├── 06_add_twin_features.py
│   ├── 07_train_stacking.py
│   ├── 08_evaluate.py
│   └── feature_schema.json
│
├── corpus/                         # PSB app reference corpus (gitignored)
│   ├── registry_builder.py
│   └── apps/                       # Real PSB APKs stored here
│
├── scripts/                        # Utility scripts
│   ├── setup_dev.sh
│   ├── seed_corpus.sh
│   ├── daily_malware_pull.py
│   └── export_iocs.py
│
├── tests/
│   ├── unit/
│   ├── integration/
│   └── fixtures/
│       └── sample_apks/
│
├── docs/
│   ├── api_reference.md
│   ├── app_twin_engine.md
│   └── dataset_strategy.md
│
└── nginx/
    └── nginx.conf                  # Reverse proxy config
```

---

## 2. Development Environment Setup

### 2.1 Host System Prerequisites

BankShield requires a Linux host (Ubuntu 22.04 LTS recommended) or WSL2 on Windows. The dynamic sandbox requires KVM/hardware virtualization.

```bash
# Verify virtualization support (required for Android AVD)
egrep -c '(vmx|svm)' /proc/cpuinfo   # Must be > 0
```

**Minimum hardware**:
| Resource | Minimum | Recommended |
|---|---|---|
| CPU | 4 cores | 8+ cores |
| RAM | 16 GB | 32 GB |
| Storage | 100 GB SSD | 250 GB NVMe |
| GPU | Not required | Optional (GenAI inference) |

### 2.2 System-Level Dependencies

```bash
# 1. Update system
sudo apt update && sudo apt upgrade -y

# 2. Install Java 11 (required by Apktool and JADX)
sudo apt install -y openjdk-11-jdk
java -version  # Should print: openjdk version "11.x.x"

# 3. Install Python 3.11
sudo apt install -y python3.11 python3.11-venv python3.11-dev python3-pip

# 4. Install Android SDK tools (for ADB)
sudo apt install -y android-tools-adb android-tools-fastboot

# 5. Install ssdeep (fuzzy hashing, required by App Twin Engine)
sudo apt install -y libfuzzy-dev ssdeep

# 6. Install image processing libs (required by UI comparator)
sudo apt install -y libwebp-dev libjpeg-dev libpng-dev libfreetype6-dev

# 7. Install Docker + Docker Compose
sudo apt install -y ca-certificates curl gnupg
curl -fsSL https://download.docker.com/linux/ubuntu/gpg | sudo gpg --dearmor -o /usr/share/keyrings/docker.gpg
echo "deb [arch=$(dpkg --print-architecture) signed-by=/usr/share/keyrings/docker.gpg] https://download.docker.com/linux/ubuntu $(lsb_release -cs) stable" | sudo tee /etc/apt/sources.list.d/docker.list
sudo apt update && sudo apt install -y docker-ce docker-ce-cli containerd.io docker-compose-plugin
sudo usermod -aG docker $USER   # Allow running docker without sudo

# 8. Install Apktool
wget https://raw.githubusercontent.com/iBotPeaches/Apktool/master/scripts/linux/apktool -O /usr/local/bin/apktool
wget https://bitbucket.org/iBotPeaches/apktool/downloads/apktool_2.9.3.jar -O /usr/local/bin/apktool.jar
chmod +x /usr/local/bin/apktool

# 9. Install JADX
wget https://github.com/skylot/jadx/releases/download/v1.4.7/jadx-1.4.7.zip
unzip jadx-1.4.7.zip -d /opt/jadx
ln -s /opt/jadx/bin/jadx /usr/local/bin/jadx

# 10. Install Ollama (local LLM runtime)
curl -fsSL https://ollama.ai/install.sh | sh
ollama pull mistral          # 4.1 GB download
ollama pull llama3.1:8b      # 4.7 GB download
```

### 2.3 Python Virtual Environment

```bash
# Clone repo
git clone https://github.com/your-org/bankshield.git
cd bankshield

# Create virtual environment
python3.11 -m venv .venv
source .venv/bin/activate

# Install all backend dependencies
pip install -r backend/requirements.txt
```

**`backend/requirements.txt`** (complete):
```txt
# Web Framework
fastapi==0.111.0
uvicorn[standard]==0.30.1
python-multipart==0.0.9     # File upload handling

# Async Task Queue
celery==5.4.0
redis==5.0.4
flower==2.0.1               # Celery monitoring UI

# Database
sqlalchemy==2.0.30
alembic==1.13.1             # DB migrations
asyncpg==0.29.0             # Async PostgreSQL driver
psycopg2-binary==2.9.9

# APK Analysis
androguard==3.3.5
javalang==0.13.0            # Java AST parsing
imagehash==4.3.1            # Perceptual hashing
ssdeep==3.4                 # Fuzzy hashing
Pillow==10.3.0              # Image processing

# ML
scikit-learn==1.5.0
xgboost==2.0.3
shap==0.45.1
numpy==1.26.4
pandas==2.2.2
joblib==1.4.2               # Model serialization

# Graph DB
neo4j==5.20.0               # Official Neo4j Python driver

# Threat Intel APIs
requests==2.32.3
httpx==0.27.0               # Async HTTP

# Report Generation
reportlab==4.2.0
weasyprint==62.3
Jinja2==3.1.4               # HTML templating for PDF

# Crypto / Certificate
cryptography==42.0.8

# Validation
pydantic==2.7.4
pydantic-settings==2.3.1

# Utilities
python-dotenv==1.0.1
loguru==0.7.2               # Structured logging
aiofiles==23.2.1            # Async file I/O
python-magic==0.4.27        # File type detection
```

### 2.4 Environment Variables

Create `.env` from the template:
```bash
cp .env.example .env
nano .env
```

**`.env.example`** (complete):
```ini
# ============================
# BankShield Environment Config
# ============================

# Application
APP_ENV=development          # development | production
APP_SECRET_KEY=change-me-in-production-use-secrets-module
APP_MAX_APK_SIZE_MB=150
APP_UPLOAD_DIR=/tmp/bankshield/uploads
APP_WORK_DIR=/tmp/bankshield/work

# PostgreSQL
POSTGRES_HOST=postgres
POSTGRES_PORT=5432
POSTGRES_DB=bankshield
POSTGRES_USER=bankshield
POSTGRES_PASSWORD=changeme

# Redis
REDIS_URL=redis://redis:6379/0

# MobSF Dynamic Sandbox
MOBSF_URL=http://mobsf:8000
MOBSF_API_KEY=your-mobsf-api-key-here
MOBSF_TIMEOUT_SECONDS=300

# Ollama GenAI
OLLAMA_URL=http://ollama:11434
OLLAMA_MODEL=mistral         # or llama3.1:8b
OLLAMA_TIMEOUT_SECONDS=120

# Neo4j Knowledge Graph
NEO4J_URI=neo4j+s://your-aura-instance.databases.neo4j.io
NEO4J_USER=neo4j
NEO4J_PASSWORD=changeme
# For local dev: NEO4J_URI=bolt://neo4j:7687

# Threat Intel APIs
ABUSEIPDB_API_KEY=your-key-here
URLHAUS_ENABLED=true

# MalwareBazaar
MALWAREBAZAAR_ENABLED=true
MALWAREBAZAAR_DAILY_LIMIT=100

# Report Settings
REPORT_BANK_NAME=BankShield Security Operations
REPORT_LOGO_PATH=/app/pipeline/stage9_report/templates/bankshield_logo.png
CERT_IN_ORG_NAME=Your Bank Name Here

# Feature Flags
ENABLE_DYNAMIC_ANALYSIS=true
ENABLE_TWIN_ENGINE=true
ENABLE_GENAI=true
ENABLE_KNOWLEDGE_GRAPH=true
```

### 2.5 Database Setup

```bash
# Run PostgreSQL container for local dev
docker run -d --name bankshield-postgres \
  -e POSTGRES_DB=bankshield \
  -e POSTGRES_USER=bankshield \
  -e POSTGRES_PASSWORD=changeme \
  -p 5432:5432 postgres:16

# Run migrations
cd backend
alembic upgrade head

# Verify tables created
psql -h localhost -U bankshield -d bankshield -c "\dt"
```

---

## 3. Stage 1 — APK Intake & Validation

### 3.1 Purpose

Every APK entering the pipeline must be validated as a genuine APK file, assigned stable identifiers, and checked against the result cache to avoid redundant processing.

### 3.2 APK Validation (`pipeline/stage1_intake/validator.py`)

```python
import magic
import zipfile
import os
from pathlib import Path
from loguru import logger

class ApkValidationError(Exception):
    pass

class ApkValidator:
    """Validates that an uploaded file is a genuine, non-corrupted APK."""
    
    MAX_SIZE_BYTES = 150 * 1024 * 1024   # 150 MB hard limit
    REQUIRED_ENTRIES = ["AndroidManifest.xml", "classes.dex"]
    
    def validate(self, file_path: str) -> None:
        """
        Raises ApkValidationError if the file is not a valid APK.
        A valid APK is a ZIP file containing AndroidManifest.xml and classes.dex.
        """
        path = Path(file_path)
        
        # 1. File existence check
        if not path.exists():
            raise ApkValidationError(f"File not found: {file_path}")
        
        # 2. File size check
        size = path.stat().st_size
        if size > self.MAX_SIZE_BYTES:
            raise ApkValidationError(
                f"APK exceeds maximum size: {size / 1024 / 1024:.1f} MB > 150 MB"
            )
        if size < 1024:
            raise ApkValidationError("File is too small to be a valid APK (<1 KB)")
        
        # 3. MIME type check using libmagic (not filename extension)
        mime = magic.from_file(file_path, mime=True)
        if mime not in ("application/zip", "application/java-archive",
                        "application/vnd.android.package-archive"):
            raise ApkValidationError(
                f"File is not an APK/ZIP. Detected MIME: {mime}"
            )
        
        # 4. ZIP integrity check
        try:
            with zipfile.ZipFile(file_path, 'r') as zf:
                bad_file = zf.testzip()
                if bad_file:
                    raise ApkValidationError(f"Corrupted entry in APK: {bad_file}")
                
                # 5. Required entry check
                entries = set(zf.namelist())
                for required in self.REQUIRED_ENTRIES:
                    if required not in entries:
                        raise ApkValidationError(
                            f"Missing required APK entry: {required}"
                        )
                
                # 6. Multiple DEX check (note for later stages)
                dex_count = sum(1 for e in entries if e.startswith("classes") and e.endswith(".dex"))
                logger.info(f"APK has {dex_count} DEX file(s)")
                
        except zipfile.BadZipFile as e:
            raise ApkValidationError(f"File is not a valid ZIP/APK: {e}")
        
        logger.info(f"APK validation passed: {path.name} ({size / 1024:.1f} KB)")
```

### 3.3 Hash Computation (`pipeline/stage1_intake/hasher.py`)

```python
import hashlib
from pathlib import Path

def compute_hashes(file_path: str) -> dict:
    """Compute MD5, SHA1, and SHA256 hashes of the APK file."""
    md5 = hashlib.md5()
    sha1 = hashlib.sha1()
    sha256 = hashlib.sha256()
    
    with open(file_path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            md5.update(chunk)
            sha1.update(chunk)
            sha256.update(chunk)
    
    return {
        "md5": md5.hexdigest(),
        "sha1": sha1.hexdigest(),
        "sha256": sha256.hexdigest(),
        "file_size_bytes": Path(file_path).stat().st_size,
    }
```

### 3.4 Cache Check

Before queuing a new analysis job, the pipeline checks if the SHA256 has been seen before:

```python
# backend/worker/pipeline.py (intake section)
from backend.database import get_db
from backend.models.analysis_result import AnalysisResult

async def check_cache(sha256: str) -> AnalysisResult | None:
    """Return cached result if this APK was previously analyzed."""
    async with get_db() as db:
        result = await db.execute(
            select(AnalysisResult).where(AnalysisResult.sha256 == sha256)
        )
        return result.scalar_one_or_none()
```

If a cached result exists, it is returned immediately — no re-analysis occurs unless the analyst explicitly requests a forced re-scan.

### 3.5 Stage 1 Output Schema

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

---

## 4. Stage 2 — Static Analysis

### 4.1 Purpose

Extract all observable properties of the APK without executing any code: manifest contents, permissions, certificate details, hardcoded strings, and code structure. This is the foundation for all subsequent stages.

### 4.2 Decompilation Wrapper (`pipeline/stage2_static/decompiler.py`)

```python
import subprocess
import shutil
import os
from pathlib import Path
from loguru import logger

class Decompiler:
    """
    Wraps Apktool (smali + resources) and JADX (Java source reconstruction).
    Both tools are required; JADX output is used for AST analysis in Stage 3.
    """
    
    def __init__(self, work_dir: str):
        self.work_dir = Path(work_dir)
    
    def decompile_apktool(self, apk_path: str) -> Path:
        """
        Run Apktool to extract smali, resources, and manifest.
        Returns path to the output directory.
        """
        out_dir = self.work_dir / "apktool_out"
        if out_dir.exists():
            shutil.rmtree(out_dir)
        
        cmd = [
            "apktool", "d",
            "--no-src",          # Don't baksmali yet (we use JADX for Java)
            "--force-manifest",  # Always decode manifest
            "--output", str(out_dir),
            apk_path
        ]
        
        logger.info(f"Running Apktool: {' '.join(cmd)}")
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
        
        if result.returncode != 0:
            raise RuntimeError(f"Apktool failed:\n{result.stderr}")
        
        logger.info(f"Apktool completed. Output: {out_dir}")
        return out_dir
    
    def decompile_jadx(self, apk_path: str) -> Path:
        """
        Run JADX to reconstruct Java source code.
        This is slower but needed for AST-level analysis in Stage 3.
        """
        out_dir = self.work_dir / "jadx_out"
        if out_dir.exists():
            shutil.rmtree(out_dir)
        
        cmd = [
            "jadx",
            "--output-dir", str(out_dir),
            "--no-res",                  # Don't export resources (Apktool does this)
            "--deobf",                   # Attempt deobfuscation
            "--show-bad-code",           # Include partially decompiled code
            "--threads-count", "4",
            apk_path
        ]
        
        logger.info(f"Running JADX: {' '.join(cmd)}")
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
        
        # JADX returns non-zero even on partial success; check output dir instead
        java_files = list(out_dir.rglob("*.java"))
        if not java_files:
            raise RuntimeError(f"JADX produced no Java files. Stderr:\n{result.stderr[:2000]}")
        
        logger.info(f"JADX completed. {len(java_files)} Java files decompiled.")
        return out_dir
```

### 4.3 Manifest Parser (`pipeline/stage2_static/manifest_parser.py`)

```python
import xml.etree.ElementTree as ET
from androguard.core.apk import APK
from pathlib import Path

ANDROID_NS = "http://schemas.android.com/apk/res/android"

class ManifestParser:
    """Parse AndroidManifest.xml and extract all security-relevant fields."""
    
    def parse(self, apktool_out_dir: str) -> dict:
        manifest_path = Path(apktool_out_dir) / "AndroidManifest.xml"
        tree = ET.parse(manifest_path)
        root = tree.getroot()
        
        return {
            "package_name": root.get("package"),
            "version_name": root.get(f"{{{ANDROID_NS}}}versionName"),
            "version_code": root.get(f"{{{ANDROID_NS}}}versionCode"),
            "min_sdk": self._get_sdk(root, "minSdkVersion"),
            "target_sdk": self._get_sdk(root, "targetSdkVersion"),
            "permissions": self._get_permissions(root),
            "activities": self._get_components(root, "activity"),
            "services": self._get_components(root, "service"),
            "receivers": self._get_components(root, "receiver"),
            "providers": self._get_components(root, "provider"),
            "exported_components": self._get_exported(root),
            "intent_filters": self._get_intent_filters(root),
            "application_flags": self._get_app_flags(root),
        }
    
    def _get_sdk(self, root, attr) -> int:
        uses_sdk = root.find("uses-sdk")
        if uses_sdk is None:
            return 0
        val = uses_sdk.get(f"{{{ANDROID_NS}}}{attr}", "0")
        return int(val) if val.isdigit() else 0
    
    def _get_permissions(self, root) -> list[str]:
        return [
            e.get(f"{{{ANDROID_NS}}}name", "")
            for e in root.findall("uses-permission")
        ]
    
    def _get_components(self, root, tag: str) -> list[dict]:
        app = root.find("application")
        if app is None:
            return []
        components = []
        for elem in app.findall(tag):
            name = elem.get(f"{{{ANDROID_NS}}}name", "")
            exported = elem.get(f"{{{ANDROID_NS}}}exported", "false")
            components.append({
                "name": name,
                "exported": exported.lower() == "true",
                "permission": elem.get(f"{{{ANDROID_NS}}}permission"),
            })
        return components
    
    def _get_exported(self, root) -> list[dict]:
        """Return all components with exported=true across all types."""
        exported = []
        for tag in ["activity", "service", "receiver", "provider"]:
            for comp in self._get_components(root, tag):
                if comp["exported"]:
                    comp["type"] = tag
                    exported.append(comp)
        return exported
    
    def _get_intent_filters(self, root) -> list[str]:
        """Extract all action names from intent filters."""
        actions = []
        for elem in root.iter("action"):
            name = elem.get(f"{{{ANDROID_NS}}}name", "")
            if name:
                actions.append(name)
        return list(set(actions))
    
    def _get_app_flags(self, root) -> dict:
        app = root.find("application")
        if app is None:
            return {}
        return {
            "debuggable": app.get(f"{{{ANDROID_NS}}}debuggable", "false") == "true",
            "allow_backup": app.get(f"{{{ANDROID_NS}}}allowBackup", "true") == "true",
            "network_security_config": app.get(f"{{{ANDROID_NS}}}networkSecurityConfig"),
        }
```

### 4.4 Permission Analyzer (`pipeline/stage2_static/permission_analyzer.py`)

```python
# Tiered permission risk classification
PERMISSION_RISK = {
    # CRITICAL — Direct OTP/credential theft vector
    "android.permission.READ_SMS": "CRITICAL",
    "android.permission.RECEIVE_SMS": "CRITICAL",
    "android.permission.SEND_SMS": "CRITICAL",
    "android.permission.BIND_DEVICE_ADMIN": "CRITICAL",
    "android.permission.BIND_ACCESSIBILITY_SERVICE": "CRITICAL",
    "android.permission.READ_CALL_LOG": "CRITICAL",
    "android.permission.PROCESS_OUTGOING_CALLS": "CRITICAL",
    
    # HIGH — Privacy / overlay / surveillance
    "android.permission.SYSTEM_ALERT_WINDOW": "HIGH",
    "android.permission.RECORD_AUDIO": "HIGH",
    "android.permission.READ_CONTACTS": "HIGH",
    "android.permission.GET_ACCOUNTS": "HIGH",
    "android.permission.USE_CREDENTIALS": "HIGH",
    "android.permission.READ_PHONE_STATE": "HIGH",
    
    # MEDIUM — Risky but not always malicious
    "android.permission.CAMERA": "MEDIUM",
    "android.permission.READ_EXTERNAL_STORAGE": "MEDIUM",
    "android.permission.WRITE_EXTERNAL_STORAGE": "MEDIUM",
    "android.permission.INTERNET": "MEDIUM",
    "android.permission.ACCESS_FINE_LOCATION": "MEDIUM",
    
    # LOW — Normal app permissions
    "android.permission.VIBRATE": "LOW",
    "android.permission.WAKE_LOCK": "LOW",
    "android.permission.RECEIVE_BOOT_COMPLETED": "MEDIUM",
}

def classify_permissions(permissions: list[str]) -> dict:
    """
    Classify a list of permission strings by risk tier.
    Returns counts and lists for each tier.
    """
    result = {"CRITICAL": [], "HIGH": [], "MEDIUM": [], "LOW": [], "UNKNOWN": []}
    for perm in permissions:
        tier = PERMISSION_RISK.get(perm, "UNKNOWN")
        result[tier].append(perm)
    
    result["risk_summary"] = {
        "critical_count": len(result["CRITICAL"]),
        "high_count": len(result["HIGH"]),
        "overall_risk": _compute_perm_risk(result),
    }
    return result

def _compute_perm_risk(classified: dict) -> str:
    if classified["CRITICAL"]:
        return "CRITICAL"
    elif len(classified["HIGH"]) >= 2:
        return "HIGH"
    elif classified["HIGH"]:
        return "MEDIUM"
    return "LOW"
```

### 4.5 Certificate Analyzer (`pipeline/stage2_static/cert_analyzer.py`)

```python
import subprocess
import json
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.backends import default_backend
from androguard.core.apk import APK
import datetime

class CertificateAnalyzer:
    
    def analyze(self, apk_path: str) -> dict:
        apk = APK(apk_path)
        certs = apk.get_certificates_der_v2() or apk.get_certificates_der_v3()
        
        if not certs:
            # Fallback: parse META-INF/*.RSA manually
            certs = self._extract_metainf_cert(apk_path)
        
        if not certs:
            return {"error": "No signing certificate found", "self_signed": True}
        
        cert_der = certs[0]
        cert = x509.load_der_x509_certificate(cert_der, default_backend())
        
        # Compute fingerprints
        sha256_fp = cert.fingerprint(hashes.SHA256()).hex().upper()
        sha256_fp_colon = ':'.join(sha256_fp[i:i+2] for i in range(0, len(sha256_fp), 2))
        
        # Self-signed check: issuer == subject
        is_self_signed = cert.issuer == cert.subject
        
        # Validity period
        now = datetime.datetime.utcnow()
        not_before = cert.not_valid_before
        not_after = cert.not_valid_after
        validity_days = (not_after - not_before).days
        days_since_issued = (now - not_before).days
        
        result = {
            "sha256_fingerprint": sha256_fp_colon,
            "issuer": cert.issuer.rfc4514_string(),
            "subject": cert.subject.rfc4514_string(),
            "not_before": not_before.isoformat(),
            "not_after": not_after.isoformat(),
            "validity_days": validity_days,
            "days_since_issued": days_since_issued,
            "is_self_signed": is_self_signed,
            "is_expired": now > not_after,
            "is_debug_cert": self._is_debug_cert(cert),
            "serial_number": str(cert.serial_number),
        }
        return result
    
    def _is_debug_cert(self, cert) -> bool:
        """Debug certs have CN=Android Debug or O=Android."""
        issuer_str = cert.issuer.rfc4514_string().lower()
        return "android debug" in issuer_str or (
            "cn=android" in issuer_str and "o=android" in issuer_str
        )
```

### 4.6 String Extractor (`pipeline/stage2_static/string_extractor.py`)

```python
import re
import subprocess
from pathlib import Path

# Regex patterns for security-relevant strings
PATTERNS = {
    "ip_address": re.compile(
        r'\b(?:\d{1,3}\.){3}\d{1,3}\b'
    ),
    "url_http": re.compile(
        r'https?://[^\s\'"<>]{5,200}', re.IGNORECASE
    ),
    "phone_number": re.compile(
        r'(?:\+91|91)?[6-9]\d{9}\b'
    ),
    "otp_regex": re.compile(
        r'(?i)(otp|one.time.pass|verification.code).{0,50}\d{4,8}'
    ),
    "base64_payload": re.compile(
        r'[A-Za-z0-9+/]{50,}={0,2}'  # Long base64 = potential encoded payload
    ),
    "banking_keywords": re.compile(
        r'(?i)(password|pin|cvv|card.number|account.number|netbanking|'
        r'upi|ifsc|otp|aadhaar|pan.number|balance|transfer)', 
    ),
    "suspicious_commands": re.compile(
        r'(?i)(su\b|chmod|/system/bin|shell\.exec|runtime\.exec)'
    ),
}

class StringExtractor:
    
    def extract(self, apktool_out_dir: str) -> dict:
        """Extract all strings from smali files and classify by pattern."""
        all_strings = self._extract_smali_strings(apktool_out_dir)
        
        findings = {pat: [] for pat in PATTERNS}
        for string in all_strings:
            for pattern_name, regex in PATTERNS.items():
                if regex.search(string):
                    findings[pattern_name].append(string)
        
        # Deduplicate
        for k in findings:
            findings[k] = list(set(findings[k]))[:50]  # Cap at 50 per category
        
        return {
            "total_strings_scanned": len(all_strings),
            "findings": findings,
            "has_suspicious_urls": len(findings["url_http"]) > 0,
            "has_ip_addresses": len(findings["ip_address"]) > 0,
            "has_otp_patterns": len(findings["otp_regex"]) > 0,
        }
    
    def _extract_smali_strings(self, apktool_out_dir: str) -> list[str]:
        """Use grep to extract all quoted string constants from smali files."""
        result = subprocess.run(
            ["grep", "-rh", '-oP', r'(?<=const-string[^"]*")([^"]+)(?=")',
             str(Path(apktool_out_dir) / "smali")],
            capture_output=True, text=True, timeout=60
        )
        return [s.strip() for s in result.stdout.splitlines() if len(s.strip()) > 3]
```

### 4.7 Stage 2 Output Schema

```json
{
  "stage": "STATIC_ANALYSIS",
  "status": "COMPLETED",
  "manifest": {
    "package_name": "com.fake.boiupdate",
    "version_name": "3.2.1",
    "min_sdk": 21,
    "target_sdk": 33,
    "permissions": ["READ_SMS", "RECEIVE_SMS", "INTERNET", "..."],
    "exported_components": [{"name": "SmsInterceptReceiver", "type": "receiver"}],
    "application_flags": {"debuggable": false, "allow_backup": true}
  },
  "permissions": {
    "CRITICAL": ["READ_SMS", "RECEIVE_SMS"],
    "HIGH": ["SYSTEM_ALERT_WINDOW"],
    "risk_summary": {"critical_count": 2, "overall_risk": "CRITICAL"}
  },
  "certificate": {
    "sha256_fingerprint": "7B:22:...",
    "is_self_signed": true,
    "is_debug_cert": false,
    "days_since_issued": 12
  },
  "strings": {
    "has_suspicious_urls": true,
    "findings": {
      "ip_address": ["185.234.xx.xx"],
      "url_http": ["http://185.234.xx.xx/api/collect"],
      "otp_regex": ["otp.*[0-9]{6}"]
    }
  }
}
```

---

## 5. Stage 3 — App Twin Detection Engine

*(Full technical detail is in `bankshield_app_twin_and_datasets.md`. This section covers the integration interface and how the engine slots into the pipeline.)*

### 5.1 Engine Invocation (`pipeline/stage3_twin/engine.py`)

```python
from .cert_comparator import CertificateComparator
from .manifest_diff import ManifestDiffer
from .code_diff import CodeDiffer
from .ui_comparator import UIComparator
from .network_diff import NetworkDiffer
from .scorer import TwinScorer
import json
from pathlib import Path

PSB_REGISTRY_PATH = Path(__file__).parent / "psb_registry.json"

class AppTwinEngine:
    """
    Orchestrates the 5-level comparison between a suspicious APK
    and the closest matching PSB app in the reference corpus.
    """
    
    def __init__(self):
        with open(PSB_REGISTRY_PATH) as f:
            self.registry = json.load(f)
        
        self.cert_comparator = CertificateComparator(self.registry)
        self.manifest_differ = ManifestDiffer(self.registry)
        self.code_differ = CodeDiffer()
        self.ui_comparator = UIComparator()
        self.network_differ = NetworkDiffer(self.registry)
        self.scorer = TwinScorer()
    
    def analyze(self, 
                suspicious_apk: str,
                static_result: dict,
                work_dir: str) -> dict:
        """
        Run full 5-level App Twin analysis.
        Returns a TamperingReport dict.
        """
        # Step 1: Identify which PSB app this might be cloning
        candidate = self._identify_candidate(static_result)
        
        if not candidate:
            return {
                "status": "NO_MATCH",
                "message": "Suspicious APK does not appear to clone any known PSB app",
                "twin_similarity_score": 0,
                "tamper_risk_score": 0,
            }
        
        real_apk_path = candidate["apk_path"]
        
        # Step 2: Run all 5 comparison levels
        results = {}
        results["L1"] = self.cert_comparator.compare(suspicious_apk, candidate)
        results["L2"] = self.manifest_differ.diff(suspicious_apk, candidate)
        results["L3"] = self.code_differ.diff(suspicious_apk, real_apk_path, work_dir)
        results["L4"] = self.ui_comparator.compare(suspicious_apk, real_apk_path, work_dir)
        results["L5"] = self.network_differ.diff(suspicious_apk, candidate)
        
        # Step 3: Weighted fusion into final score
        report = self.scorer.compute(results, candidate)
        return report
    
    def _identify_candidate(self, static_result: dict) -> dict | None:
        """
        Find the most likely PSB app being cloned using package name
        similarity and UI similarity heuristics.
        """
        pkg = static_result["manifest"]["package_name"]
        
        # Exact package match (re-signed clone)
        for entry in self.registry["apps"]:
            if entry["package_name"] == pkg:
                return entry
        
        # Typosquat detection: check Levenshtein distance
        from difflib import SequenceMatcher
        best_match = None
        best_ratio = 0.0
        for entry in self.registry["apps"]:
            ratio = SequenceMatcher(None, pkg, entry["package_name"]).ratio()
            if ratio > best_ratio:
                best_ratio = ratio
                best_match = entry
        
        # Require at least 60% package name similarity to proceed
        if best_ratio >= 0.60:
            return best_match
        
        return None
```

### 5.2 PSB Registry Schema (`pipeline/stage3_twin/psb_registry.json`)

```json
{
  "version": "1.2",
  "last_updated": "2024-12-01T00:00:00Z",
  "apps": [
    {
      "bank": "Bank of India",
      "app_name": "BOI Mobile",
      "package_name": "com.bankofindia.BOIMobile",
      "version_name": "3.2.1",
      "version_code": "321",
      "sha256": "REAL_APP_SHA256_HERE",
      "apk_path": "/corpus/apps/boi_mobile_3.2.1.apk",
      "cert_sha256_fingerprint": "3A:F1:...",
      "cert_issuer": "O=Bank of India, CN=BOI Mobile App",
      "permissions": [
        "android.permission.INTERNET",
        "android.permission.CAMERA"
      ],
      "hardcoded_endpoints": [
        "api.bankofindia.com",
        "netbanking.bankofindia.co.in"
      ],
      "resource_phash_corpus": {
        "ic_launcher.png": "ffd8a27f3e12...",
        "bg_login.png": "00ff12a3...",
        "drawable-splash.png": "abcdef12..."
      },
      "class_inventory": {
        "total_classes": 412,
        "class_names": ["com.bankofindia.mobile.LoginActivity", "..."]
      }
    }
  ]
}
```

---

## 6. Stage 4 — Dynamic Sandbox Analysis

### 6.1 Purpose

Execute the APK in an isolated Android environment and observe runtime behavior: network connections, file system operations, API calls, and overlay attempts. This catches behaviors that cannot be detected statically (e.g., code that's downloaded and executed at runtime).

### 6.2 MobSF Overview

Mobile Security Framework (MobSF) provides a Docker-based Android emulator with built-in traffic interception via mitmproxy. BankShield interacts with it exclusively via MobSF's REST API.

**MobSF in Docker** (included in `docker-compose.yml`):
```yaml
mobsf:
  image: opensecurity/mobile-security-framework-mobsf:latest
  ports:
    - "8000:8000"
  volumes:
    - mobsf_data:/home/mobsf/.MobSF
  environment:
    - MOBSF_API_KEY_FILE=/run/secrets/mobsf_api_key
  restart: unless-stopped
```

### 6.3 MobSF Client (`pipeline/stage4_dynamic/mobsf_client.py`)

```python
import httpx
import asyncio
from pathlib import Path
from loguru import logger

class MobSFClient:
    """Async wrapper around MobSF's REST API."""
    
    def __init__(self, base_url: str, api_key: str, timeout: int = 300):
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.headers = {"Authorization": api_key}
        self.timeout = timeout
    
    async def upload(self, apk_path: str) -> dict:
        """Upload APK to MobSF. Returns {hash, scan_type, file_name}."""
        async with httpx.AsyncClient(timeout=60) as client:
            with open(apk_path, "rb") as f:
                files = {"file": (Path(apk_path).name, f, "application/octet-stream")}
                response = await client.post(
                    f"{self.base_url}/api/v1/upload",
                    headers=self.headers,
                    files=files
                )
                response.raise_for_status()
                return response.json()
    
    async def run_static_scan(self, file_hash: str) -> dict:
        """Trigger MobSF static scan (used for certificate chain analysis)."""
        async with httpx.AsyncClient(timeout=120) as client:
            response = await client.post(
                f"{self.base_url}/api/v1/scan",
                headers=self.headers,
                data={"hash": file_hash, "re_scan": 0}
            )
            response.raise_for_status()
            return response.json()
    
    async def run_dynamic_analysis(self, file_hash: str) -> dict:
        """
        Start dynamic analysis in MobSF's Android emulator.
        This starts the emulator, installs the APK, and runs it for 60 seconds.
        """
        async with httpx.AsyncClient(timeout=self.timeout) as client:
            # Start analysis
            start = await client.post(
                f"{self.base_url}/api/v1/dynamic/start_analysis",
                headers=self.headers,
                data={"hash": file_hash, "re_dynamic": 0}
            )
            start.raise_for_status()
            logger.info(f"Dynamic analysis started for {file_hash}")
            
            # Wait for analysis to complete (MobSF runs app for 60s)
            await asyncio.sleep(90)   # Allow 90s for startup + execution
            
            # Fetch dynamic report
            report = await client.post(
                f"{self.base_url}/api/v1/dynamic/report_json",
                headers=self.headers,
                data={"hash": file_hash}
            )
            report.raise_for_status()
            return report.json()
    
    async def get_network_pcap(self, file_hash: str) -> bytes:
        """Download the network capture (PCAP) from dynamic analysis."""
        async with httpx.AsyncClient(timeout=60) as client:
            response = await client.post(
                f"{self.base_url}/api/v1/dynamic/pcap",
                headers=self.headers,
                data={"hash": file_hash, "pcap_file": f"{file_hash}.pcap"}
            )
            response.raise_for_status()
            return response.content
```

### 6.4 Behavior Parser (`pipeline/stage4_dynamic/behavior_parser.py`)

```python
class BehaviorParser:
    """Parse MobSF's dynamic analysis JSON into BankShield's behavioral schema."""
    
    # Suspicious API calls to flag
    SUSPICIOUS_APIS = {
        "android.telephony.SmsManager": "OTP_THEFT_VECTOR",
        "android.telephony.TelephonyManager.getSubscriberId": "IMSI_THEFT",
        "android.telephony.TelephonyManager.getDeviceId": "IMEI_THEFT",
        "android.provider.ContactsContract": "CONTACTS_ACCESS",
        "android.media.MediaRecorder": "AUDIO_RECORDING",
        "android.content.ClipboardManager": "CLIPBOARD_SNIFF",
        "android.view.WindowManager.LayoutParams.TYPE_SYSTEM_ALERT": "OVERLAY_ATTACK",
        "java.lang.Runtime.exec": "SHELL_EXECUTION",
        "dalvik.system.DexClassLoader": "DYNAMIC_CODE_LOAD",
    }
    
    def parse(self, mobsf_report: dict) -> dict:
        network_calls = self._parse_network(mobsf_report)
        api_calls = self._parse_api_calls(mobsf_report)
        file_ops = self._parse_file_ops(mobsf_report)
        overlays = self._detect_overlays(mobsf_report)
        
        return {
            "network_calls": network_calls,
            "suspicious_api_calls": api_calls,
            "file_operations": file_ops,
            "overlay_detected": overlays["detected"],
            "overlay_details": overlays["details"],
            "behavioral_timeline": self._build_timeline(mobsf_report),
            "c2_connections": self._extract_c2(network_calls),
            "data_exfiltrated": self._detect_exfiltration(network_calls),
        }
    
    def _parse_network(self, report: dict) -> list[dict]:
        connections = []
        network_data = report.get("network", {})
        
        for conn in network_data.get("network_list", []):
            connections.append({
                "timestamp_offset": conn.get("time"),
                "destination_ip": conn.get("ip"),
                "destination_port": conn.get("port"),
                "domain": conn.get("domain"),
                "protocol": conn.get("protocol"),
                "data_sent_bytes": conn.get("sent"),
                "request_preview": conn.get("request", "")[:500],
            })
        
        return connections
    
    def _detect_overlays(self, report: dict) -> dict:
        """
        Overlay attacks use SYSTEM_ALERT_WINDOW to draw a fake UI on top
        of legitimate apps, stealing credentials typed underneath.
        """
        apis = report.get("apkid", {}).get("results", [])
        overlay_indicators = [
            "TYPE_SYSTEM_OVERLAY",
            "TYPE_SYSTEM_ALERT", 
            "TYPE_APPLICATION_OVERLAY",
            "SYSTEM_ALERT_WINDOW"
        ]
        
        found = []
        for indicator in overlay_indicators:
            if any(indicator in str(api) for api in apis):
                found.append(indicator)
        
        return {
            "detected": len(found) > 0,
            "details": found
        }
    
    def _extract_c2(self, network_calls: list[dict]) -> list[dict]:
        """Identify C2 connections: outbound POST requests to non-bank IPs."""
        c2_candidates = []
        KNOWN_BANK_IPS = {"13.234.", "52.66.", "103.25."}  # AWS India, etc.
        
        for conn in network_calls:
            ip = conn.get("destination_ip", "")
            is_known_bank = any(ip.startswith(prefix) for prefix in KNOWN_BANK_IPS)
            
            if not is_known_bank and conn.get("data_sent_bytes", 0) > 0:
                c2_candidates.append(conn)
        
        return c2_candidates
    
    def _build_timeline(self, report: dict) -> list[dict]:
        """Construct a human-readable behavioral timeline."""
        events = []
        offset = 0
        
        for api in report.get("activities", []):
            events.append({
                "time_offset_seconds": offset,
                "event": api.get("name"),
                "category": self.SUSPICIOUS_APIS.get(api.get("name"), "NORMAL"),
            })
            offset += 2   # Approximate spacing
        
        return sorted(events, key=lambda x: x["time_offset_seconds"])
```

### 6.5 Stage 4 Output Schema

```json
{
  "stage": "DYNAMIC_ANALYSIS",
  "status": "COMPLETED",
  "execution_duration_seconds": 90,
  "network_calls": [
    {
      "timestamp_offset": 12,
      "destination_ip": "185.234.xx.xx",
      "destination_port": 80,
      "domain": null,
      "data_sent_bytes": 243,
      "request_preview": "POST /api/collect HTTP/1.1\nContent-Type: application/json\n{\"otp\":\"482931\",\"phone\":\"98xxxxxxxx\"}"
    }
  ],
  "suspicious_api_calls": [
    {"api": "android.telephony.SmsManager", "flag": "OTP_THEFT_VECTOR", "count": 3}
  ],
  "overlay_detected": true,
  "c2_connections": [{"destination_ip": "185.234.xx.xx", "data_sent_bytes": 243}],
  "data_exfiltrated": true,
  "behavioral_timeline": [
    {"time_offset_seconds": 4, "event": "SMS_RECEIVED broadcast intercepted", "category": "OTP_THEFT_VECTOR"},
    {"time_offset_seconds": 12, "event": "POST to 185.234.xx.xx:80", "category": "C2_COMMUNICATION"}
  ]
}
```

---

*[Continued in Part 2 — Stages 5–9 and Platform Layer]*
