"""RepoShield LangGraph StateGraph orchestration.

Workflow topology:
START
 -> validate_repository
 -> (invalid) -> generate_report -> save_results -> END
 -> clone_repository
 -> (failed)  -> generate_report -> save_results -> END
 -> analyze_repository
 -> generate_sbom
 -> [parallel] security_scan | dependency_scan
 -> normalize_findings
 -> (has findings) -> retrieve_security_knowledge -> validate_findings
 -> (empty)        -> validate_findings
 -> calculate_risk
 -> generate_report
 -> save_results
 -> END
"""

from __future__ import annotations

import time
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from langgraph.graph import END, START, StateGraph

from app.agents.dependency_agent import run_dependency_analysis_agent, run_sbom_step
from app.agents.report_agent import (
    calculate_risk_summary,
    determine_audit_status,
    run_report_generation_agent,
)
from app.agents.repository_agent import run_repository_analysis_agent
from app.agents.security_agent import run_security_analysis_agent
from app.agents.validation_agent import deduplicate_findings, run_validation_agent
from app.config.settings import Settings, get_settings
from app.database.repository import AuditRepository, create_audit_repository
from app.graph.state import AuditState
from app.mcp.client import RepoShieldMCPClient
from app.models.domain import (
    AuditStatus,
    FailureClass,
    NormalizedFinding,
    RetrievedChunk,
    TraceEvent,
)
from app.ontology.knowledge_graph import build_ontology_for_audit
from app.rag.pipeline import RAGPipeline
from app.services.llm import GeminiClient
from app.services.security import SecurityValidationError, cleanup_workspace, validate_github_url


@dataclass
class WorkflowDeps:
    """Injectable dependencies for clean testing and production wiring."""

    settings: Settings
    mcp_client: Any
    repository: AuditRepository
    llm_client: GeminiClient | None = None
    rag_pipeline: RAGPipeline | None = None
    resolve_dns: bool = True


def build_default_deps(settings: Settings | None = None) -> WorkflowDeps:
    cfg = settings or get_settings()
    cfg.ensure_runtime_dirs()
    return WorkflowDeps(
        settings=cfg,
        mcp_client=RepoShieldMCPClient(),
        repository=create_audit_repository(cfg),
        llm_client=GeminiClient(cfg),
        rag_pipeline=RAGPipeline(cfg),
        resolve_dns=True,
    )


def build_audit_graph(deps: WorkflowDeps):
    """Compile and return the LangGraph ``StateGraph`` for repository auditing."""
    graph = StateGraph(AuditState)

    # --- Node 1: validate_repository ---
    def validate_repository_node(state: AuditState) -> dict[str, Any]:
        audit_id = state["audit_id"]
        raw_url = state["repository_url"]
        start = time.perf_counter()

        # Support explicitly opted-in local fixture evaluation without bypassing prod SSRF rules.
        if deps.settings.allow_local_fixture_paths and state.get("workspace_path"):
            duration_ms = round((time.perf_counter() - start) * 1000, 2)
            return {
                "url_valid": True,
                "clone_ok": True,
                "normalized_url": raw_url,
                "cleanup_workspace": False,
                "status": AuditStatus.RUNNING,
                "trace_events": [
                    TraceEvent(
                        audit_id=audit_id,
                        agent_name="orchestrator",
                        tool_name="validate_repository",
                        duration_ms=duration_ms,
                        output_status="ok_fixture",
                    )
                ],
            }

        try:
            normalized_url, owner, repo = validate_github_url(raw_url, resolve_dns=deps.resolve_dns)
            duration_ms = round((time.perf_counter() - start) * 1000, 2)
            return {
                "url_valid": True,
                "normalized_url": normalized_url,
                "owner": owner,
                "repo_name": repo,
                "status": AuditStatus.RUNNING,
                "trace_events": [
                    TraceEvent(
                        audit_id=audit_id,
                        agent_name="orchestrator",
                        tool_name="validate_repository",
                        duration_ms=duration_ms,
                        output_status="ok",
                    )
                ],
            }
        except SecurityValidationError as exc:
            duration_ms = round((time.perf_counter() - start) * 1000, 2)
            return {
                "url_valid": False,
                "clone_ok": False,
                "status": AuditStatus.FAILED,
                "errors": [str(exc)],
                "trace_events": [
                    TraceEvent(
                        audit_id=audit_id,
                        agent_name="orchestrator",
                        tool_name="validate_repository",
                        duration_ms=duration_ms,
                        input_valid=False,
                        output_status="rejected",
                        error_message=str(exc),
                        failure_class=FailureClass.REPOSITORY_DATA_FAILURE,
                    )
                ],
            }

    # --- Node 2: clone_repository (via MCP) ---
    def clone_repository_node(state: AuditState) -> dict[str, Any]:
        if state.get("clone_ok") and state.get("workspace_path"):
            return {"clone_ok": True}

        audit_id = state["audit_id"]
        start = time.perf_counter()
        resp = deps.mcp_client.call_tool(
            "clone_repository",
            {"repo_url": state.get("normalized_url") or state["repository_url"]},
            audit_id=audit_id,
        )
        duration_ms = round((time.perf_counter() - start) * 1000, 2)

        if not resp.get("ok") or not resp.get("workspace_path"):
            err = str(resp.get("error", "Repository clone failed."))
            return {
                "clone_ok": False,
                "status": AuditStatus.FAILED,
                "errors": [err],
                "trace_events": [
                    TraceEvent(
                        audit_id=audit_id,
                        agent_name="orchestrator",
                        tool_name="clone_repository",
                        duration_ms=duration_ms,
                        output_status="failed",
                        error_message=err,
                        failure_class=FailureClass.REPOSITORY_DATA_FAILURE,
                    )
                ],
            }

        return {
            "clone_ok": True,
            "workspace_path": str(resp["workspace_path"]),
            "cleanup_workspace": True,
            "commit_sha": str(resp.get("commit_sha", "")),
            "owner": str(resp.get("owner", state.get("owner", ""))),
            "repo_name": str(resp.get("name", state.get("repo_name", ""))),
            "trace_events": [
                TraceEvent(
                    audit_id=audit_id,
                    agent_name="orchestrator",
                    tool_name="clone_repository",
                    duration_ms=duration_ms,
                    output_status="ok",
                )
            ],
        }

    # --- Node 3: analyze_repository (Agent 1) ---
    def analyze_repository_node(state: AuditState) -> dict[str, Any]:
        analysis, traces, warnings = run_repository_analysis_agent(
            audit_id=state["audit_id"],
            repository_url=state.get("normalized_url") or state["repository_url"],
            owner=state.get("owner", ""),
            name=state.get("repo_name", ""),
            commit_sha=state.get("commit_sha", ""),
            workspace_path=state["workspace_path"],
            mcp_client=deps.mcp_client,
            llm_client=deps.llm_client,
        )
        return {
            "repository_analysis": analysis,
            "detected_languages": analysis.languages if analysis else {},
            "dependency_manifests": [m.model_dump(mode="json") for m in analysis.dependency_manifests] if analysis else [],
            "warnings": warnings,
            "trace_events": traces,
        }

    # --- Node 4: generate_sbom (Syft via MCP) ---
    def generate_sbom_node(state: AuditState) -> dict[str, Any]:
        sbom, sr, traces, warnings = run_sbom_step(
            audit_id=state["audit_id"],
            workspace_path=state["workspace_path"],
            mcp_client=deps.mcp_client,
        )
        return {
            "sbom": sbom,
            "scanner_statuses": {sr.scanner: sr},
            "warnings": warnings,
            "trace_events": traces,
        }

    # --- Node 5a: security_scan (Agent 2 — parallel branch) ---
    def security_scan_node(state: AuditState) -> dict[str, Any]:
        findings, statuses, traces, warnings = run_security_analysis_agent(
            audit_id=state["audit_id"],
            workspace_path=state["workspace_path"],
            mcp_client=deps.mcp_client,
        )
        return {
            "security_findings": findings,
            "scanner_statuses": statuses,
            "warnings": warnings,
            "trace_events": traces,
        }

    # --- Node 5b: dependency_scan (Agent 3 — parallel branch) ---
    def dependency_scan_node(state: AuditState) -> dict[str, Any]:
        findings, statuses, traces, warnings = run_dependency_analysis_agent(
            audit_id=state["audit_id"],
            workspace_path=state["workspace_path"],
            mcp_client=deps.mcp_client,
        )
        return {
            "dependency_findings": findings,
            "scanner_statuses": statuses,
            "warnings": warnings,
            "trace_events": traces,
        }

    # --- Node 6: normalize_findings (join of parallel branches) ---
    def normalize_findings_node(state: AuditState) -> dict[str, Any]:
        combined: list[NormalizedFinding] = [
            *(state.get("security_findings") or []),
            *(state.get("dependency_findings") or []),
        ]
        deduped, _ = deduplicate_findings(combined)
        return {
            "normalized_findings": deduped,
            "trace_events": [
                TraceEvent(
                    audit_id=state["audit_id"],
                    agent_name="orchestrator",
                    tool_name="normalize_findings",
                    output_status="ok" if deduped else "empty",
                )
            ],
        }

    # --- Node 7: retrieve_security_knowledge (RAG + OWL ontology) ---
    def retrieve_knowledge_node(state: AuditState) -> dict[str, Any]:
        start = time.perf_counter()
        chunks: list[RetrievedChunk] = []
        warnings: list[str] = []
        seen_ids: set[str] = set()
        findings = state.get("normalized_findings") or []

        if deps.rag_pipeline is not None and findings:
            # Build unique targeted queries from CWEs and finding categories (bounded for speed).
            queries: list[tuple[str, str | None]] = []
            seen_q: set[str] = set()
            for f in findings:
                if f.cwe_ids:
                    for cwe in f.cwe_ids[:2]:
                        key = f"cwe:{cwe}"
                        if key not in seen_q:
                            seen_q.add(key)
                            queries.append((f"{cwe} {f.title} remediation", cwe))
                else:
                    key = f"cat:{f.category.value}:{f.rule_id}"
                    if key not in seen_q:
                        seen_q.add(key)
                        queries.append((f"{f.category.value} {f.title} secure remediation", None))
                if len(queries) >= 8:
                    break

            for query_text, cwe_filter in queries:
                try:
                    hits = deps.rag_pipeline.retrieve(query_text, top_k=2, cwe_filter=cwe_filter)
                    for hit in hits:
                        if hit.doc_id not in seen_ids:
                            seen_ids.add(hit.doc_id)
                            chunks.append(hit)
                except Exception as exc:  # noqa: BLE001
                    warnings.append(f"RAG retrieval warning: {exc}")

        duration_ms = round((time.perf_counter() - start) * 1000, 2)
        return {
            "retrieved_knowledge": chunks,
            "warnings": warnings,
            "trace_events": [
                TraceEvent(
                    audit_id=state["audit_id"],
                    agent_name="rag_pipeline",
                    tool_name="retrieve_security_knowledge",
                    duration_ms=duration_ms,
                    output_status="ok",
                )
            ],
        }

    # --- Node 8: validate_findings (Agent 4) ---
    def validate_findings_node(state: AuditState) -> dict[str, Any]:
        validated, traces, warnings = run_validation_agent(
            audit_id=state["audit_id"],
            normalized_findings=state.get("normalized_findings") or [],
            retrieved_knowledge=state.get("retrieved_knowledge") or [],
            llm_client=deps.llm_client,
        )
        return {
            "validated_findings": validated,
            "warnings": warnings,
            "trace_events": traces,
        }

    # --- Node 9: calculate_risk (+ build RDF/OWL ontology) ---
    def calculate_risk_node(state: AuditState) -> dict[str, Any]:
        validated = state.get("validated_findings") or []
        risk = calculate_risk_summary(validated)
        ontology_summary = build_ontology_for_audit(
            state["audit_id"],
            state.get("repository_analysis"),
            state.get("sbom"),
            validated,
            export_dir=deps.settings.ontology_export_dir,
        )
        status = determine_audit_status(
            state.get("errors") or [],
            state.get("scanner_statuses") or {},
        )
        return {
            "risk_summary": risk,
            "ontology_summary": ontology_summary,
            "status": status,
            "trace_events": [
                TraceEvent(
                    audit_id=state["audit_id"],
                    agent_name="orchestrator",
                    tool_name="calculate_risk_and_ontology",
                    output_status="ok",
                )
            ],
        }

    # --- Node 10: generate_report (Agent 5) ---
    def generate_report_node(state: AuditState) -> dict[str, Any]:
        validated = state.get("validated_findings") or []
        risk = state.get("risk_summary") or calculate_risk_summary(validated)
        status = state.get("status") or determine_audit_status(
            state.get("errors") or [],
            state.get("scanner_statuses") or {},
        )
        report, traces, warnings = run_report_generation_agent(
            audit_id=state["audit_id"],
            repository_url=state.get("normalized_url") or state["repository_url"],
            status=status,
            repository_analysis=state.get("repository_analysis"),
            sbom_summary=state.get("sbom"),
            validated_findings=validated,
            risk_summary=risk,
            scanner_statuses=state.get("scanner_statuses") or {},
            ontology_summary=state.get("ontology_summary") or {},
            errors=state.get("errors") or [],
            warnings=state.get("warnings") or [],
            reports_dir=deps.settings.reports_dir,
            llm_client=deps.llm_client,
        )
        return {
            "report": report,
            "risk_summary": risk,
            "status": status,
            "warnings": warnings,
            "trace_events": traces,
        }

    # --- Node 11: save_results (MongoDB + cleanup temp repo) ---
    def save_results_node(state: AuditState) -> dict[str, Any]:
        completed_at = datetime.now(UTC).isoformat()
        report = state.get("report")
        risk = state.get("risk_summary")
        repo_analysis = state.get("repository_analysis")
        sbom = state.get("sbom")
        scanner_statuses = state.get("scanner_statuses") or {}

        document = {
            "audit_id": state["audit_id"],
            "repository_url": state.get("normalized_url") or state["repository_url"],
            "status": (state.get("status") or AuditStatus.COMPLETED).value,
            "created_at": state.get("created_at") or completed_at,
            "completed_at": completed_at,
            "repository_info": repo_analysis.model_dump(mode="json") if repo_analysis else None,
            "sbom_summary": sbom.model_dump(mode="json") if sbom else None,
            "security_findings": [f.model_dump(mode="json") for f in (state.get("security_findings") or [])],
            "dependency_findings": [f.model_dump(mode="json") for f in (state.get("dependency_findings") or [])],
            "validated_findings": [vf.model_dump(mode="json") for vf in (state.get("validated_findings") or [])],
            "risk_score": risk.score if risk else 0.0,
            "risk_summary": risk.model_dump(mode="json") if risk else None,
            "scanner_statuses": {k: v.model_dump(mode="json", exclude={"findings"}) for k, v in scanner_statuses.items()},
            "ontology_summary": state.get("ontology_summary") or {},
            "ontology_turtle_path": (state.get("ontology_summary") or {}).get("turtle_path"),
            "errors": state.get("errors") or [],
            "warnings": state.get("warnings") or [],
            "trace_events": [t.model_dump(mode="json") for t in (state.get("trace_events") or [])],
            "report": report.model_dump(mode="json") if report else None,
        }
        deps.repository.save_audit(document)

        # Always remove temporary cloned workspace after the audit finishes.
        if state.get("cleanup_workspace") and state.get("workspace_path"):
            cleanup_workspace(state["workspace_path"], settings=deps.settings)

        return {"status": state.get("status") or AuditStatus.COMPLETED}

    # Register nodes
    graph.add_node("validate_repository", validate_repository_node)
    graph.add_node("clone_repository", clone_repository_node)
    graph.add_node("analyze_repository", analyze_repository_node)
    graph.add_node("generate_sbom", generate_sbom_node)
    graph.add_node("security_scan", security_scan_node)
    graph.add_node("dependency_scan", dependency_scan_node)
    graph.add_node("normalize_findings", normalize_findings_node)
    graph.add_node("retrieve_security_knowledge", retrieve_knowledge_node)
    graph.add_node("validate_findings", validate_findings_node)
    graph.add_node("calculate_risk", calculate_risk_node)
    graph.add_node("generate_report", generate_report_node)
    graph.add_node("save_results", save_results_node)

    # Edges + conditional routing
    graph.add_edge(START, "validate_repository")
    graph.add_conditional_edges(
        "validate_repository",
        lambda s: "clone_repository" if s.get("url_valid") else "generate_report",
        {"clone_repository": "clone_repository", "generate_report": "generate_report"},
    )
    graph.add_conditional_edges(
        "clone_repository",
        lambda s: "analyze_repository" if s.get("clone_ok") else "generate_report",
        {"analyze_repository": "analyze_repository", "generate_report": "generate_report"},
    )
    graph.add_edge("analyze_repository", "generate_sbom")

    # Parallel fan-out & fan-in for independent security & dependency scans
    graph.add_edge("generate_sbom", "security_scan")
    graph.add_edge("generate_sbom", "dependency_scan")
    graph.add_edge("security_scan", "normalize_findings")
    graph.add_edge("dependency_scan", "normalize_findings")

    # Skip RAG retrieval when no findings exist
    graph.add_conditional_edges(
        "normalize_findings",
        lambda s: "retrieve_security_knowledge" if (s.get("normalized_findings")) else "validate_findings",
        {
            "retrieve_security_knowledge": "retrieve_security_knowledge",
            "validate_findings": "validate_findings",
        },
    )
    graph.add_edge("retrieve_security_knowledge", "validate_findings")
    graph.add_edge("validate_findings", "calculate_risk")
    graph.add_edge("calculate_risk", "generate_report")
    graph.add_edge("generate_report", "save_results")
    graph.add_edge("save_results", END)

    return graph.compile()


def execute_audit(
    repository_url: str,
    *,
    deps: WorkflowDeps | None = None,
    audit_id: str | None = None,
    workspace_path: str | None = None,
) -> AuditState:
    """Run a full LangGraph security audit synchronously and return final state."""
    runtime_deps = deps or build_default_deps()
    compiled = build_audit_graph(runtime_deps)
    aid = audit_id or f"audit_{uuid.uuid4().hex[:12]}"
    initial: AuditState = {
        "audit_id": aid,
        "repository_url": repository_url,
        "created_at": datetime.now(UTC).isoformat(),
        "status": AuditStatus.QUEUED,
        "security_findings": [],
        "dependency_findings": [],
        "scanner_statuses": {},
        "errors": [],
        "warnings": [],
        "trace_events": [],
    }
    if workspace_path:
        initial["workspace_path"] = workspace_path
    return compiled.invoke(initial)
