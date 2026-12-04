from pathlib import Path
from pydantic_settings import BaseSettings, SettingsConfigDict

_ENV_FILE = Path(__file__).resolve().parent.parent / ".env"


class Settings(BaseSettings):
    """Application settings loaded from environment variables (case-insensitive)."""

    model_config = SettingsConfigDict(
        env_file=str(_ENV_FILE),
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    # ── Application ──────────────────────────────────────────────────────
    app_env: str = "development"                # development | production
    app_secret_key: str = "change-me-in-production-use-secrets-module"
    app_max_apk_size_mb: int = 250
    app_upload_dir: str = "/tmp/bankshield/uploads"
    app_work_dir: str = "/tmp/bankshield/work"

    # ── URL-based APK intake ─────────────────────────────────────────────
    app_url_download_timeout_seconds: int = 120
    app_allow_private_url_hosts: bool = False   # SSRF guard: when False, URLs
                                                # resolving to private/loopback
                                                # ranges are rejected

    # ── MongoDB (primary datastore for BankShield) ───────────────────────
    mongodb_url: str = "mongodb://localhost:27017"
    mongodb_db: str = "bankshield"

    # ── Redis (Celery broker + result backend) ───────────────────────────
    redis_url: str = "redis://localhost:6379/0"
    celery_broker_url: str = "redis://localhost:6379/0"
    celery_result_backend: str = "redis://localhost:6379/1"

    # ── Stage 4: VirusTotal (file reputation lookup) ──────────────────────
    virustotal_enabled: bool = False
    virustotal_api_key: str = ""
    virustotal_api_url: str = "https://www.virustotal.com/api/v3/files"
    virustotal_timeout_seconds: int = 30
    virustotal_max_retries: int = 3
    virustotal_cache_ttl_days: int = 30

    # ── Feature flags (later stages) ─────────────────────────────────────
    enable_dynamic_analysis: bool = False
    enable_twin_engine: bool = True
    enable_genai: bool = False      # Stage 7 — True attempts an Ollama LLM
                                    # narrative; a deterministic template
                                    # narrative is always produced as fallback
    enable_knowledge_graph: bool = True     # Stage 8 — writes to Neo4j and
                                            # degrades to UNAVAILABLE if the
                                            # graph is unreachable
    enable_ml_scoring: bool = True      # Stage 6 (falls back to rule-based
                                        # scorer if the trained models are absent)

    # ── Stage 7: Ollama (local GenAI endpoint) ─────────────────────────────
    ollama_base_url: str = "http://localhost:11434"
    ollama_model: str = "mistral"
    ollama_timeout_seconds: int = 30

    # ── Stage 8: Neo4j knowledge graph ─────────────────────────────────────
    neo4j_uri: str = "bolt://localhost:7687"
    neo4j_user: str = "neo4j"
    neo4j_password: str = ""
    neo4j_timeout_seconds: int = 10


settings = Settings()
