"""Agent 1: Repository Analysis Agent."""

from __future__ import annotations

import time
from typing import Any

from app.models.domain import (
    FailureClass,
    RepositoryAnalysis,
    TraceEvent,
)
from app.services.llm import GeminiClient


def run_repository_analysis_agent(
    *,
    audit_id: str,
    repository_url: str,
    owner: str,
    name: str,
    commit_sha: str,
    workspace_path: str,
    mcp_client: Any,
    llm_client: GeminiClient | None = None,
) -> tuple[RepositoryAnalysis | None, list[TraceEvent], list[str]]:
    """Inspect repository structure and return a Pydantic-validated ``RepositoryAnalysis``."""
    traces: list[TraceEvent] = []
    warnings: list[str] = []
    start = time.perf_counter()

    resp = mcp_client.call_tool(
        "inspect_repository",
        {"workspace_path": workspace_path},
        audit_id=audit_id,
    )
    duration_ms = round((time.perf_counter() - start) * 1000, 2)

    if not resp.get("ok") or "analysis" not in resp:
        err = str(resp.get("error", "Repository inspection failed."))
        traces.append(
            TraceEvent(
                audit_id=audit_id,
                agent_name="repository_analysis_agent",
                tool_name="inspect_repository",
                duration_ms=duration_ms,
                output_status="failed",
                error_message=err,
                failure_class=FailureClass.REPOSITORY_DATA_FAILURE,
            )
        )
        return None, traces, [err]

    raw = dict(resp["analysis"])
    raw["repository_url"] = repository_url
    raw["owner"] = owner
    raw["name"] = name or raw.get("name", "")
    raw["commit_sha"] = commit_sha
    analysis = RepositoryAnalysis.model_validate(raw)

    # Optional Gemini enrichment for high-level architecture summary (never blocks audit).
    model_used: str | None = None
    tokens: dict[str, int] = {}
    if llm_client and llm_client.available:
        prompt = (
            "Summarize this repository inventory in 2 concise factual sentences for a security audit. "
            "Do not invent files, frameworks, or vulnerabilities.\n\n"
            f"Name: {analysis.name}\n"
            f"Languages: {analysis.languages}\n"
            f"Frameworks: {analysis.frameworks}\n"
            f"Manifests: {[m.path for m in analysis.dependency_manifests]}\n"
            f"Entry points: {analysis.entry_points}\n"
            f"Config files: {analysis.config_files[:15]}\n"
            f"Important modules: {analysis.important_modules[:10]}"
        )
        llm_resp = llm_client.generate_text(
            prompt,
            system_instruction="You are a careful security auditor summarizing factual repository metadata.",
            audit_id=audit_id,
            agent_name="repository_analysis_agent",
        )
        model_used = llm_resp.model_name
        tokens = llm_resp.token_usage
        if llm_resp.success and llm_resp.text:
            analysis.summary = llm_resp.text
        elif llm_resp.error_message:
            warnings.append(f"LLM repository summary unavailable: {llm_resp.error_message}")

    traces.append(
        TraceEvent(
            audit_id=audit_id,
            agent_name="repository_analysis_agent",
            tool_name="inspect_repository",
            duration_ms=duration_ms,
            output_status="ok",
            model_name=model_used,
            token_usage=tokens,
        )
    )
    return analysis, traces, warnings
