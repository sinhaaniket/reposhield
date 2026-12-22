"""RepoShield MCP Server exposing repository and security scanner tools via official MCP SDK."""

from __future__ import annotations

import sys
import time
from pathlib import Path
from typing import Any

# Ensure `app` package is importable when executed as a standalone stdio script.
_BACKEND_DIR = Path(__file__).resolve().parents[2]
if str(_BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(_BACKEND_DIR))

from mcp.server.fastmcp import FastMCP  # noqa: E402

from app.config.logging import configure_logging, get_logger, log_event  # noqa: E402
from app.config.settings import get_settings  # noqa: E402
from app.models.domain import FailureClass  # noqa: E402
from app.services.reporting import build_simple_report_from_findings  # noqa: E402
from app.services.security import (  # noqa: E402
    SecurityValidationError,
    clone_public_github_repo,
    validate_workspace_path,
)
from app.tools import repo_inspector, scanners  # noqa: E402

configure_logging("INFO")
logger = get_logger("reposhield.mcp.server")

mcp = FastMCP("reposhield-mcp")


def _wrap_tool_call(tool_name: str, fn, *args, **kwargs) -> dict[str, Any]:
    start = time.perf_counter()
    try:
        result = fn(*args, **kwargs)
        duration_ms = round((time.perf_counter() - start) * 1000, 2)
        log_event(logger, 20, "MCP tool completed", tool_name=tool_name, duration_ms=duration_ms, output_status="ok")
        return result
    except SecurityValidationError as exc:
        duration_ms = round((time.perf_counter() - start) * 1000, 2)
        log_event(
            logger,
            30,
            "MCP tool validation rejected input",
            tool_name=tool_name,
            duration_ms=duration_ms,
            error_message=str(exc),
            failure_class=FailureClass.REPOSITORY_DATA_FAILURE.value,
        )
        return {"ok": False, "error": str(exc), "failure_class": FailureClass.REPOSITORY_DATA_FAILURE.value}
    except Exception as exc:  # noqa: BLE001
        duration_ms = round((time.perf_counter() - start) * 1000, 2)
        log_event(
            logger,
            40,
            "MCP tool execution failed",
            tool_name=tool_name,
            duration_ms=duration_ms,
            error_message=f"{type(exc).__name__}: {exc}",
            failure_class=FailureClass.TOOL_FAILURE.value,
        )
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}", "failure_class": FailureClass.TOOL_FAILURE.value}


@mcp.tool()
def clone_repository(repo_url: str) -> dict[str, Any]:
    """Safely shallow-clone a validated public GitHub HTTPS repository into an isolated workspace."""

    def _impl() -> dict[str, Any]:
        cfg = get_settings()
        workspace, commit_sha, owner, repo = clone_public_github_repo(repo_url, settings=cfg)
        return {
            "ok": True,
            "workspace_path": str(workspace),
            "commit_sha": commit_sha,
            "owner": owner,
            "name": repo,
            "repository_url": f"https://github.com/{owner}/{repo}",
        }

    return _wrap_tool_call("clone_repository", _impl)


@mcp.tool()
def inspect_repository(workspace_path: str) -> dict[str, Any]:
    """Inspect a cloned repository workspace and return a structured RepositoryAnalysis object."""

    def _impl() -> dict[str, Any]:
        cfg = get_settings()
        ws = validate_workspace_path(workspace_path, cfg)
        analysis = repo_inspector.inspect_repository(ws)
        return {"ok": True, "analysis": analysis.model_dump(mode="json")}

    return _wrap_tool_call("inspect_repository", _impl)


@mcp.tool()
def discover_dependencies(workspace_path: str) -> dict[str, Any]:
    """Discover dependency manifests and lockfiles inside a repository workspace."""

    def _impl() -> dict[str, Any]:
        cfg = get_settings()
        ws = validate_workspace_path(workspace_path, cfg)
        manifests = repo_inspector.discover_dependencies(ws)
        return {"ok": True, "manifests": [m.model_dump(mode="json") for m in manifests]}

    return _wrap_tool_call("discover_dependencies", _impl)


@mcp.tool()
def run_semgrep(workspace_path: str) -> dict[str, Any]:
    """Run Semgrep SAST scanner against a repository workspace and return normalized findings."""

    def _impl() -> dict[str, Any]:
        cfg = get_settings()
        result = scanners.run_semgrep(workspace_path, settings=cfg)
        return {"ok": True, "result": result.model_dump(mode="json")}

    return _wrap_tool_call("run_semgrep", _impl)


@mcp.tool()
def run_gitleaks(workspace_path: str) -> dict[str, Any]:
    """Run Gitleaks secret scanner against a repository workspace (values redacted) and return normalized findings."""

    def _impl() -> dict[str, Any]:
        cfg = get_settings()
        result = scanners.run_gitleaks(workspace_path, settings=cfg)
        return {"ok": True, "result": result.model_dump(mode="json")}

    return _wrap_tool_call("run_gitleaks", _impl)


@mcp.tool()
def run_osv_scanner(workspace_path: str) -> dict[str, Any]:
    """Run OSV-Scanner against dependency manifests/lockfiles and return normalized vulnerability findings."""

    def _impl() -> dict[str, Any]:
        cfg = get_settings()
        result = scanners.run_osv_scanner(workspace_path, settings=cfg)
        return {"ok": True, "result": result.model_dump(mode="json")}

    return _wrap_tool_call("run_osv_scanner", _impl)


@mcp.tool()
def run_trivy(workspace_path: str) -> dict[str, Any]:
    """Run Trivy filesystem scanner for vulnerabilities, misconfigurations, and secrets."""

    def _impl() -> dict[str, Any]:
        cfg = get_settings()
        result = scanners.run_trivy(workspace_path, settings=cfg)
        return {"ok": True, "result": result.model_dump(mode="json")}

    return _wrap_tool_call("run_trivy", _impl)


@mcp.tool()
def generate_sbom(workspace_path: str) -> dict[str, Any]:
    """Generate a CycloneDX JSON Software Bill of Materials (SBOM) using Syft."""

    def _impl() -> dict[str, Any]:
        cfg = get_settings()
        ws = validate_workspace_path(workspace_path, cfg)
        out_path = cfg.reports_dir / "audits" / f"{ws.name}_sbom.cdx.json"
        summary, scan_result = scanners.generate_sbom(ws, output_path=out_path, settings=cfg)
        return {
            "ok": True,
            "sbom": summary.model_dump(mode="json"),
            "result": scan_result.model_dump(mode="json"),
        }

    return _wrap_tool_call("generate_sbom", _impl)


@mcp.tool()
def retrieve_vulnerability_information(package_name: str, version: str, ecosystem: str = "") -> dict[str, Any]:
    """Retrieve known vulnerability advisories for a package/version from the public OSV API."""

    def _impl() -> dict[str, Any]:
        info = repo_inspector.lookup_osv_vulnerability(package_name, version, ecosystem=ecosystem)
        return {"ok": info.get("error") is None, "data": info}

    return _wrap_tool_call("retrieve_vulnerability_information", _impl)


@mcp.tool()
def generate_security_report(findings: list[dict[str, Any]]) -> dict[str, Any]:
    """Generate a structured Markdown/JSON security report summary from normalized findings."""

    def _impl() -> dict[str, Any]:
        if not isinstance(findings, list):
            raise SecurityValidationError("findings must be a list of finding objects.")
        return {"ok": True, "report": build_simple_report_from_findings(findings)}

    return _wrap_tool_call("generate_security_report", _impl)


def main() -> None:
    mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
