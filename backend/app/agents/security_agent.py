"""Agent 2: Security Analysis Agent (Semgrep + Gitleaks via MCP)."""

from __future__ import annotations

import time
from typing import Any

from app.models.domain import (
    FailureClass,
    NormalizedFinding,
    ScannerExecutionResult,
    ScannerStatus,
    TraceEvent,
)


def run_security_analysis_agent(
    *,
    audit_id: str,
    workspace_path: str,
    mcp_client: Any,
) -> tuple[list[NormalizedFinding], dict[str, ScannerExecutionResult], list[TraceEvent], list[str]]:
    """Execute deterministic SAST (Semgrep) and secret detection (Gitleaks) via MCP."""
    findings: list[NormalizedFinding] = []
    statuses: dict[str, ScannerExecutionResult] = {}
    traces: list[TraceEvent] = []
    warnings: list[str] = []

    for scanner_name, tool_name in (("semgrep", "run_semgrep"), ("gitleaks", "run_gitleaks")):
        start = time.perf_counter()
        resp = mcp_client.call_tool(tool_name, {"workspace_path": workspace_path}, audit_id=audit_id)
        duration_ms = round((time.perf_counter() - start) * 1000, 2)

        if resp.get("ok") and "result" in resp:
            sr = ScannerExecutionResult.model_validate(resp["result"])
        else:
            err = str(resp.get("error", f"{scanner_name} MCP call failed."))
            sr = ScannerExecutionResult(
                scanner=scanner_name,
                status=ScannerStatus.FAILED,
                duration_ms=duration_ms,
                error_message=err,
                failure_class=FailureClass.TOOL_FAILURE,
            )

        statuses[scanner_name] = sr
        findings.extend(sr.findings)
        if sr.status != ScannerStatus.SUCCESS:
            warnings.append(f"{scanner_name} status={sr.status.value}: {sr.error_message or 'no details'}")

        traces.append(
            TraceEvent(
                audit_id=audit_id,
                agent_name="security_analysis_agent",
                tool_name=tool_name,
                duration_ms=sr.duration_ms or duration_ms,
                output_status=sr.status.value,
                error_message=sr.error_message,
                failure_class=sr.failure_class,
                retry_count=sr.retry_count,
            )
        )

    return findings, statuses, traces, warnings
