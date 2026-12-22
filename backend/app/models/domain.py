"""Strongly typed Pydantic models for RepoShield agents, tools, API, and storage."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"
    UNKNOWN = "unknown"


SEVERITY_ORDER: dict[Severity, int] = {
    Severity.CRITICAL: 5,
    Severity.HIGH: 4,
    Severity.MEDIUM: 3,
    Severity.LOW: 2,
    Severity.INFO: 1,
    Severity.UNKNOWN: 0,
}

SEVERITY_WEIGHTS: dict[Severity, float] = {
    Severity.CRITICAL: 25.0,
    Severity.HIGH: 15.0,
    Severity.MEDIUM: 7.0,
    Severity.LOW: 2.0,
    Severity.INFO: 0.5,
    Severity.UNKNOWN: 1.0,
}


class FindingCategory(StrEnum):
    SAST = "sast"
    SECRET = "secret"
    DEPENDENCY = "dependency"
    MISCONFIGURATION = "misconfiguration"
    AI_SUGGESTED = "ai_suggested"


class FindingSource(StrEnum):
    SEMGREP = "semgrep"
    GITLEAKS = "gitleaks"
    OSV_SCANNER = "osv-scanner"
    TRIVY = "trivy"
    SYFT = "syft"
    GEMINI = "gemini"


class ValidationStatus(StrEnum):
    CONFIRMED = "confirmed"
    POTENTIAL = "potential"
    NEEDS_HUMAN_REVIEW = "needs_human_review"
    LIKELY_FALSE_POSITIVE = "likely_false_positive"


class ScannerStatus(StrEnum):
    SUCCESS = "success"
    PARTIAL = "partial"
    FAILED = "failed"
    TIMEOUT = "timeout"
    UNAVAILABLE = "unavailable"
    SKIPPED = "skipped"


class AuditStatus(StrEnum):
    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"
    PARTIAL = "partial"
    FAILED = "failed"


class FailureClass(StrEnum):
    AGENT_FAILURE = "agent_failure"
    TOOL_FAILURE = "tool_failure"
    REPOSITORY_DATA_FAILURE = "repository_data_failure"
    LLM_FAILURE = "llm_failure"
    RAG_RETRIEVAL_FAILURE = "rag_retrieval_failure"
    EVALUATION_FAILURE = "evaluation_failure"


def utc_now() -> datetime:
    return datetime.now(UTC)


class TraceEvent(BaseModel):
    audit_id: str
    agent_name: str
    tool_name: str = ""
    duration_ms: float = 0.0
    input_valid: bool = True
    output_status: str = "ok"
    error_message: str | None = None
    failure_class: FailureClass | None = None
    retry_count: int = 0
    model_name: str | None = None
    token_usage: dict[str, int] = Field(default_factory=dict)
    timestamp: datetime = Field(default_factory=utc_now)


class DependencyManifest(BaseModel):
    path: str
    ecosystem: str
    manifest_type: str  # e.g., "requirements.txt", "package-lock.json", "pom.xml"
    is_lockfile: bool = False


class RepositoryAnalysis(BaseModel):
    repository_url: str
    owner: str = ""
    name: str = ""
    commit_sha: str = ""
    total_files: int = 0
    total_size_bytes: int = 0
    languages: dict[str, int] = Field(default_factory=dict)
    frameworks: list[str] = Field(default_factory=list)
    dependency_manifests: list[DependencyManifest] = Field(default_factory=list)
    config_files: list[str] = Field(default_factory=list)
    entry_points: list[str] = Field(default_factory=list)
    important_modules: list[str] = Field(default_factory=list)
    summary: str = ""


class SBOMPackage(BaseModel):
    name: str
    version: str = "unknown"
    ecosystem: str = "unknown"
    purl: str = ""
    license: str = ""
    package_type: str = ""
    direct: bool | None = None
    locations: list[str] = Field(default_factory=list)


class SBOMSummary(BaseModel):
    format: str = "cyclonedx-json"
    tool: str = "syft"
    total_packages: int = 0
    ecosystems: dict[str, int] = Field(default_factory=dict)
    packages: list[SBOMPackage] = Field(default_factory=list)
    sbom_path: str | None = None
    generated: bool = False
    message: str = ""


class DependencyInfo(BaseModel):
    package_name: str
    installed_version: str = "unknown"
    vulnerable_version_range: str = ""
    fixed_version: str = ""
    ecosystem: str = "unknown"
    dependency_type: str = "unknown"  # "direct" | "transitive" | "unknown"
    cve_ids: list[str] = Field(default_factory=list)
    ghsa_ids: list[str] = Field(default_factory=list)
    references: list[str] = Field(default_factory=list)


class NormalizedFinding(BaseModel):
    finding_id: str
    fingerprint: str
    title: str
    description: str
    category: FindingCategory
    severity: Severity = Severity.UNKNOWN
    source: FindingSource
    rule_id: str = ""
    file_path: str = ""
    start_line: int | None = None
    end_line: int | None = None
    code_snippet: str = ""
    cwe_ids: list[str] = Field(default_factory=list)
    cve_ids: list[str] = Field(default_factory=list)
    ghsa_ids: list[str] = Field(default_factory=list)
    dependency: DependencyInfo | None = None
    evidence: dict[str, Any] = Field(default_factory=dict)
    remediation: str = ""
    is_ai_suggested: bool = False
    scanner_sources: list[str] = Field(default_factory=list)


class RetrievedChunk(BaseModel):
    doc_id: str
    source: str
    title: str
    category: str
    cwe_id: str = ""
    ecosystem: str = ""
    content: str
    score: float = 0.0
    query: str = ""


class ValidatedFinding(BaseModel):
    finding: NormalizedFinding
    validation_status: ValidationStatus
    confidence: float = Field(ge=0.0, le=1.0)
    validation_notes: str = ""
    ai_explanation: str = ""
    remediation_suggestion: str = ""
    references: list[str] = Field(default_factory=list)
    duplicate_of: list[str] = Field(default_factory=list)
    code_path_relevant: bool = True
    needs_human_review: bool = False


class ScannerExecutionResult(BaseModel):
    scanner: str
    status: ScannerStatus
    duration_ms: float = 0.0
    retry_count: int = 0
    version: str = ""
    exit_code: int | None = None
    findings_count: int = 0
    findings: list[NormalizedFinding] = Field(default_factory=list)
    error_message: str | None = None
    failure_class: FailureClass | None = None
    warnings: list[str] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)


class RiskSummary(BaseModel):
    score: float = Field(default=0.0, ge=0.0, le=100.0)
    rating: str = "low"  # "minimal" | "low" | "medium" | "high" | "critical"
    total_findings: int = 0
    confirmed_findings: int = 0
    potential_findings: int = 0
    needs_human_review: int = 0
    ai_suggested_findings: int = 0
    severity_counts: dict[str, int] = Field(default_factory=dict)
    category_counts: dict[str, int] = Field(default_factory=dict)


class AuditReport(BaseModel):
    audit_id: str
    repository_url: str
    generated_at: datetime = Field(default_factory=utc_now)
    status: AuditStatus
    executive_summary: str
    risk_summary: RiskSummary
    scanner_summary: dict[str, str] = Field(default_factory=dict)
    ontology_summary: dict[str, Any] = Field(default_factory=dict)
    top_risks: list[str] = Field(default_factory=list)
    recommendations: list[str] = Field(default_factory=list)
    markdown: str = ""
    html: str = ""
    report_data: dict[str, Any] = Field(default_factory=dict)
    saved_paths: dict[str, str] = Field(default_factory=dict)


# ------------------------------------------------------------------------------
# API Request / Response Models
# ------------------------------------------------------------------------------


class AuditCreateRequest(BaseModel):
    repository_url: str = Field(..., min_length=10, max_length=500, description="Public GitHub repository HTTPS URL.")


class AuditCreateResponse(BaseModel):
    audit_id: str
    status: AuditStatus
    message: str = "Audit completed"


class AuditDetailResponse(BaseModel):
    audit_id: str
    repository_url: str
    status: AuditStatus
    created_at: datetime
    completed_at: datetime | None = None
    repository_info: RepositoryAnalysis | None = None
    sbom_summary: SBOMSummary | None = None
    security_findings: list[NormalizedFinding] = Field(default_factory=list)
    dependency_findings: list[NormalizedFinding] = Field(default_factory=list)
    validated_findings: list[ValidatedFinding] = Field(default_factory=list)
    risk_score: float = 0.0
    risk_summary: RiskSummary | None = None
    scanner_statuses: dict[str, dict[str, Any]] = Field(default_factory=dict)
    errors: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    trace_events: list[TraceEvent] = Field(default_factory=list)
    ontology_turtle_path: str | None = None
