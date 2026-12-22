"""FastAPI endpoints for submitting audits, inspecting results, downloading reports, and health."""

from __future__ import annotations

from typing import Any, Literal

from fastapi import APIRouter, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

from app.graph.workflow import WorkflowDeps, execute_audit
from app.models.domain import (
    AuditCreateRequest,
    AuditCreateResponse,
    AuditDetailResponse,
    AuditStatus,
)
from app.tools.scanners import check_scanner_availability

router = APIRouter(prefix="/api", tags=["audits"])


def _get_deps(request: Request) -> WorkflowDeps:
    return request.app.state.deps


@router.get("/health")
def health_check(request: Request) -> dict[str, Any]:
    deps = _get_deps(request)
    db_health = deps.repository.health_check()
    scanners = check_scanner_availability(deps.settings)
    return {
        "status": "ok",
        "environment": deps.settings.app_env,
        "scanner_runner_mode": deps.settings.scanner_runner_mode,
        "docker_isolation": (
            {
                "network_mode": deps.settings.docker_network_mode,
                "cpu_limit": deps.settings.docker_cpu_limit,
                "memory_limit": deps.settings.docker_memory_limit,
                "pids_limit": deps.settings.docker_pids_limit,
                "read_only_root": deps.settings.docker_read_only_root,
            }
            if deps.settings.scanner_runner_mode == "docker"
            else None
        ),
        "gemini": {
            "configured": deps.settings.gemini_configured,
            "model": deps.settings.gemini_model,
        },
        "database": db_health,
        "scanners": scanners,
    }


@router.post("/audits", response_model=AuditCreateResponse, status_code=201)
def create_audit(payload: AuditCreateRequest, request: Request) -> AuditCreateResponse:
    deps = _get_deps(request)
    final_state = execute_audit(payload.repository_url, deps=deps)
    status = final_state.get("status", AuditStatus.FAILED)
    if isinstance(status, str):
        status = AuditStatus(status)
    message = (
        final_state["errors"][0]
        if status == AuditStatus.FAILED and final_state.get("errors")
        else f"Audit finished with status '{status.value}'."
    )
    return AuditCreateResponse(
        audit_id=final_state["audit_id"],
        status=status,
        message=message,
    )


@router.get("/audits/{audit_id}", response_model=AuditDetailResponse)
def get_audit(audit_id: str, request: Request) -> AuditDetailResponse:
    deps = _get_deps(request)
    doc = deps.repository.get_audit(audit_id)
    if not doc:
        raise HTTPException(status_code=404, detail=f"Audit '{audit_id}' not found.")
    return AuditDetailResponse.model_validate(doc)


@router.get("/audits/{audit_id}/report")
def get_audit_report(
    audit_id: str,
    request: Request,
    report_format: Literal["json", "markdown", "html"] = Query(default="markdown", alias="format"),
):
    deps = _get_deps(request)
    doc = deps.repository.get_audit(audit_id)
    if not doc:
        raise HTTPException(status_code=404, detail=f"Audit '{audit_id}' not found.")
    report = doc.get("report")
    if not report:
        raise HTTPException(status_code=404, detail=f"Report for audit '{audit_id}' is not available.")

    if report_format == "markdown":
        return PlainTextResponse(content=report.get("markdown", ""), media_type="text/markdown; charset=utf-8")
    if report_format == "html":
        return HTMLResponse(content=report.get("html", ""))
    cleaned = {k: v for k, v in report.items() if k not in ("markdown", "html")}
    return JSONResponse(content=cleaned)
