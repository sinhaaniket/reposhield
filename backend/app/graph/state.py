"""Strongly typed LangGraph audit state with reducers for parallel scan branches."""

from __future__ import annotations

import operator
from typing import Annotated, Any, TypedDict

from app.models.domain import (
    AuditReport,
    AuditStatus,
    NormalizedFinding,
    RepositoryAnalysis,
    RetrievedChunk,
    RiskSummary,
    SBOMSummary,
    ScannerExecutionResult,
    TraceEvent,
    ValidatedFinding,
)


def _merge_dicts(left: dict[str, Any], right: dict[str, Any]) -> dict[str, Any]:
    merged = dict(left or {})
    merged.update(right or {})
    return merged


class AuditState(TypedDict, total=False):
    audit_id: str
    repository_url: str
    normalized_url: str
    owner: str
    repo_name: str
    commit_sha: str
    workspace_path: str
    cleanup_workspace: bool
    status: AuditStatus
    url_valid: bool
    clone_ok: bool

    repository_analysis: RepositoryAnalysis | None
    detected_languages: dict[str, int]
    dependency_manifests: list[dict[str, Any]]
    sbom: SBOMSummary | None

    # Parallel fan-out / fan-in fields use reducers so concurrent branches never clobber each other.
    security_findings: Annotated[list[NormalizedFinding], operator.add]
    dependency_findings: Annotated[list[NormalizedFinding], operator.add]
    scanner_statuses: Annotated[dict[str, ScannerExecutionResult], _merge_dicts]
    errors: Annotated[list[str], operator.add]
    warnings: Annotated[list[str], operator.add]
    trace_events: Annotated[list[TraceEvent], operator.add]

    normalized_findings: list[NormalizedFinding]
    retrieved_knowledge: list[RetrievedChunk]
    validated_findings: list[ValidatedFinding]
    risk_summary: RiskSummary | None
    ontology_summary: dict[str, Any]
    report: AuditReport | None
    created_at: str
