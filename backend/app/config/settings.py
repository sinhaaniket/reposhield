"""Application configuration loaded from environment variables and optional .env."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

PROJECT_ROOT = Path(__file__).resolve().parents[3]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=str(PROJECT_ROOT / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    # Application
    app_env: Literal["development", "testing", "production"] = "development"
    app_host: str = "127.0.0.1"
    app_port: int = 8000
    log_level: str = "INFO"

    # Google Gemini API (official google-genai SDK)
    gemini_api_key: SecretStr = SecretStr("")
    gemini_model: str = "gemini-3.5-flash-lite"
    gemini_timeout_seconds: int = Field(default=60, ge=5, le=300)
    gemini_max_retries: int = Field(default=2, ge=0, le=5)

    # MongoDB Atlas (or local MongoDB URI)
    mongodb_uri: SecretStr = SecretStr("")
    mongodb_db_name: str = "reposhield"
    mongodb_connect_timeout_ms: int = Field(default=5000, ge=500, le=60000)

    # Optional GitHub token
    github_token: SecretStr = SecretStr("")

    # Scanner execution ("docker" runs isolated containers; "local" uses native CLIs)
    scanner_runner_mode: Literal["local", "docker"] = "docker"
    scanner_timeout_seconds: int = Field(default=120, ge=5, le=900)
    scanner_max_retries: int = Field(default=1, ge=0, le=5)
    scanner_cache_dir: Path = Path("./data/scanner_cache")

    # Optional explicit binary overrides (local mode)
    semgrep_bin: str = ""
    gitleaks_bin: str = ""
    osv_scanner_bin: str = ""
    trivy_bin: str = ""
    syft_bin: str = ""

    # Docker isolation settings (when scanner_runner_mode == "docker")
    docker_cpu_limit: str = "1.0"
    docker_memory_limit: str = "1g"
    docker_pids_limit: int = Field(default=256, ge=32, le=4096)
    docker_network_mode: str = "none"
    docker_read_only_root: bool = True
    osv_docker_offline: bool = True

    # Workspace & safety limits
    max_repo_size_mb: int = Field(default=100, ge=1, le=2048)
    clone_timeout_seconds: int = Field(default=90, ge=10, le=600)
    workspace_root: Path = Path("./data/workspaces")
    keep_workspaces: bool = False
    max_request_size_bytes: int = Field(default=65536, ge=1024, le=10485760)
    allow_local_fixture_paths: bool = False

    # RAG & Knowledge Base
    knowledge_base_dir: Path = Path("./knowledge_base/documents")
    chroma_persist_dir: Path = Path("./data/chroma")
    chroma_collection_prefix: str = "reposhield_kb"
    embedding_model: str = "sentence-transformers/all-MiniLM-L6-v2"
    rag_chunk_size: int = Field(default=600, ge=100, le=4000)
    rag_chunk_overlap: int = Field(default=100, ge=0, le=1000)
    rag_top_k: int = Field(default=4, ge=1, le=20)

    # Reports & Ontology
    reports_dir: Path = Path("./reports")
    ontology_export_dir: Path = Path("./data/ontology")

    @field_validator(
        "workspace_root",
        "knowledge_base_dir",
        "chroma_persist_dir",
        "reports_dir",
        "ontology_export_dir",
        "scanner_cache_dir",
    )
    @classmethod
    def resolve_relative_paths(cls, value: Path) -> Path:
        if not value.is_absolute():
            return (PROJECT_ROOT / value).resolve()
        return value.resolve()

    @field_validator("rag_chunk_overlap")
    @classmethod
    def validate_overlap(cls, value: int, info) -> int:
        chunk_size = info.data.get("rag_chunk_size", 600)
        if value >= chunk_size:
            raise ValueError("rag_chunk_overlap must be smaller than rag_chunk_size")
        return value

    @property
    def gemini_configured(self) -> bool:
        return bool(self.gemini_api_key.get_secret_value().strip())

    @property
    def mongodb_configured(self) -> bool:
        return bool(self.mongodb_uri.get_secret_value().strip())

    def ensure_runtime_dirs(self) -> None:
        for path in (
            self.workspace_root,
            self.chroma_persist_dir,
            self.reports_dir,
            self.reports_dir / "audits",
            self.reports_dir / "evaluation",
            self.ontology_export_dir,
            self.scanner_cache_dir,
            self.scanner_cache_dir / "trivy",
            self.scanner_cache_dir / "osv",
        ):
            path.mkdir(parents=True, exist_ok=True)


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
