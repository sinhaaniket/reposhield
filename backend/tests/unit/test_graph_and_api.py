"""Unit tests for LangGraph workflow routing, parallel branches, dedup, and FastAPI endpoints."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient

from app.config.settings import Settings
from app.database.repository import InMemoryAuditRepository
from app.graph.workflow import WorkflowDeps, execute_audit
from app.main import create_app
from app.models.domain import (
    AuditStatus,
    FindingCategory,
    FindingSource,
    NormalizedFinding,
    ScannerExecutionResult,
    ScannerStatus,
    Severity,
)


class FakeMCPClient:
    """Stub MCP client strictly for isolated unit tests of graph routing and API contracts."""

    def __init__(self, *, findings: list[NormalizedFinding] | None = None, fail_semgrep: bool = False) -> None:
        self.findings = findings or []
        self.fail_semgrep = fail_semgrep
        self.calls: list[str] = []

    def call_tool(self, tool_name: str, arguments: dict[str, Any], **_kwargs) -> dict[str, Any]:
        self.calls.append(tool_name)
        if tool_name == "clone_repository":
            return {
                "ok": True,
                "workspace_path": str(Path(__file__).resolve().parent),
                "commit_sha": "abc123",
                "owner": "org",
                "name": "demo",
            }
        if tool_name == "inspect_repository":
            return {
                "ok": True,
                "analysis": {
                    "repository_url": "https://github.com/org/demo",
                    "owner": "org",
                    "name": "demo",
                    "total_files": 2,
                    "languages": {"Python": 2},
                    "frameworks": ["FastAPI"],
                    "dependency_manifests": [],
                    "config_files": [],
                    "entry_points": ["main.py"],
                    "important_modules": ["app"],
                },
            }
        if tool_name == "generate_sbom":
            return {
                "ok": True,
                "sbom": {"generated": True, "total_packages": 1, "ecosystems": {"PyPI": 1}, "packages": []},
                "result": ScannerExecutionResult(scanner="syft", status=ScannerStatus.SUCCESS).model_dump(mode="json"),
            }
        if tool_name == "run_semgrep":
            if self.fail_semgrep:
                return {
                    "ok": True,
                    "result": ScannerExecutionResult(
                        scanner="semgrep",
                        status=ScannerStatus.UNAVAILABLE,
                        error_message="semgrep unavailable on Windows",
                    ).model_dump(mode="json"),
                }
            return {
                "ok": True,
                "result": ScannerExecutionResult(
                    scanner="semgrep", status=ScannerStatus.SUCCESS, findings=[]
                ).model_dump(mode="json"),
            }
        if tool_name in ("run_gitleaks", "run_osv_scanner", "run_trivy"):
            matched = []
            if tool_name == "run_osv_scanner":
                matched = [f for f in self.findings if f.source == FindingSource.OSV_SCANNER]
            elif tool_name == "run_trivy":
                matched = [f for f in self.findings if f.source == FindingSource.TRIVY]
            elif tool_name == "run_gitleaks":
                matched = [f for f in self.findings if f.source == FindingSource.GITLEAKS]
            sc_map = {"run_gitleaks": "gitleaks", "run_osv_scanner": "osv-scanner", "run_trivy": "trivy"}
            return {
                "ok": True,
                "result": ScannerExecutionResult(
                    scanner=sc_map[tool_name],
                    status=ScannerStatus.SUCCESS,
                    findings_count=len(matched),
                    findings=matched,
                ).model_dump(mode="json"),
            }
        return {"ok": False, "error": f"Unknown tool {tool_name}"}


def _make_settings(tmp_path: Path) -> Settings:
    return Settings(
        app_env="testing",
        gemini_api_key="",
        mongodb_uri="",
        workspace_root=tmp_path / "ws",
        reports_dir=tmp_path / "reports",
        ontology_export_dir=tmp_path / "ontology",
        keep_workspaces=True,
    )


def test_graph_handles_invalid_url(tmp_path: Path):
    deps = WorkflowDeps(
        settings=_make_settings(tmp_path),
        mcp_client=FakeMCPClient(),
        repository=InMemoryAuditRepository(),
        resolve_dns=False,
    )
    state = execute_audit("http://127.0.0.1/private/repo", deps=deps)
    assert state["status"] == AuditStatus.FAILED
    assert state["report"] is not None
    assert "clone_repository" not in deps.mcp_client.calls


def test_graph_partial_scan_and_cross_scanner_dedup(tmp_path: Path):
    f_osv = NormalizedFinding(
        finding_id="osv-1",
        fingerprint="same-fp",
        title="requests 2.19.1 (CVE-2018-18074)",
        description="Redirect credential leak",
        category=FindingCategory.DEPENDENCY,
        severity=Severity.HIGH,
        source=FindingSource.OSV_SCANNER,
        file_path="requirements.txt",
        cve_ids=["CVE-2018-18074"],
        dependency={"package_name": "requests", "installed_version": "2.19.1", "ecosystem": "PyPI", "fixed_version": "2.20.0"},
        scanner_sources=["osv-scanner"],
    )
    f_trivy = f_osv.model_copy(update={"finding_id": "trivy-1", "source": FindingSource.TRIVY, "scanner_sources": ["trivy"]})
    deps = WorkflowDeps(
        settings=_make_settings(tmp_path),
        mcp_client=FakeMCPClient(findings=[f_osv, f_trivy], fail_semgrep=True),
        repository=InMemoryAuditRepository(),
        resolve_dns=False,
    )
    state = execute_audit("https://github.com/org/demo", deps=deps)
    # Semgrep unavailable -> PARTIAL (never silently fails the audit!)
    assert state["status"] == AuditStatus.PARTIAL
    # Cross-scanner duplicate merged into 1 confirmed finding with 2 sources!
    validated = state["validated_findings"]
    assert len(validated) == 1
    assert sorted(validated[0].finding.scanner_sources) == ["osv-scanner", "trivy"]
    assert validated[0].confidence >= 0.9
    assert state["ontology_summary"]["triple_count"] > 10


def test_fastapi_endpoints_end_to_end(tmp_path: Path):
    cfg = _make_settings(tmp_path)
    deps = WorkflowDeps(
        settings=cfg,
        mcp_client=FakeMCPClient(findings=[]),
        repository=InMemoryAuditRepository(),
        resolve_dns=False,
    )
    app = create_app(settings=cfg, deps=deps)
    client = TestClient(app)

    health = client.get("/api/health")
    assert health.status_code == 200
    assert health.json()["status"] == "ok"

    created = client.post("/api/audits", json={"repository_url": "https://github.com/org/clean-repo"})
    assert created.status_code == 201
    audit_id = created.json()["audit_id"]
    assert created.json()["status"] == "completed"

    detail = client.get(f"/api/audits/{audit_id}")
    assert detail.status_code == 200
    assert detail.json()["risk_score"] == 0.0

    md = client.get(f"/api/audits/{audit_id}/report?format=markdown")
    assert md.status_code == 200
    assert "RepoShield Security Audit Report" in md.text

    html_rep = client.get(f"/api/audits/{audit_id}/report?format=html")
    assert html_rep.status_code == 200
    assert "<html" in html_rep.text

    json_rep = client.get(f"/api/audits/{audit_id}/report?format=json")
    assert json_rep.status_code == 200
    assert json_rep.json()["audit_id"] == audit_id

    missing = client.get("/api/audits/does-not-exist")
    assert missing.status_code == 404
