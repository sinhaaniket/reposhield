"""Integration tests for real MCP stdio server/client round-trips and installed native scanners."""

from __future__ import annotations

from pathlib import Path

import pytest

from app.config.settings import Settings
from app.mcp.client import RepoShieldMCPClient
from app.models.domain import ScannerStatus
from app.tools import scanners

pytestmark = pytest.mark.integration


def test_mcp_server_lists_all_10_tools():
    client = RepoShieldMCPClient()
    tools = set(client.list_tools())
    expected = {
        "clone_repository",
        "inspect_repository",
        "discover_dependencies",
        "run_semgrep",
        "run_gitleaks",
        "run_osv_scanner",
        "run_trivy",
        "generate_sbom",
        "retrieve_vulnerability_information",
        "generate_security_report",
    }
    assert expected.issubset(tools)


def test_mcp_generate_security_report_roundtrip():
    client = RepoShieldMCPClient()
    resp = client.call_tool("generate_security_report", {"findings": []})
    assert resp.get("ok") is True
    assert resp["report"]["finding_count"] == 0
    assert "RepoShield Security Audit Report" in resp["report"]["markdown"]


def test_mcp_blocks_path_traversal_outside_workspace():
    client = RepoShieldMCPClient()
    outside = str(Path(__file__).resolve().parents[3])
    resp = client.call_tool("inspect_repository", {"workspace_path": outside})
    assert resp.get("ok") is False
    assert "Access denied" in resp.get("error", "")


def test_real_gitleaks_detects_synthetic_private_key(tmp_path: Path):
    if not scanners.locate_scanner_binary("gitleaks"):
        pytest.skip("gitleaks not installed")
    key_material = (
        "-----BEGIN RSA "
        + "PRIVATE KEY-----\n"
        + "MIIEowIBAAKCAQEAvFAKE0TEST0KEY0ONLY0FOR0GITLEAKS0TEST00000001\n"
        + "-----END RSA "
        + "PRIVATE KEY-----\n"
    )
    (tmp_path / "test_key.pem").write_text(key_material, encoding="utf-8")
    cfg = Settings(workspace_root=tmp_path)
    res = scanners.run_gitleaks(tmp_path, settings=cfg)
    assert res.status == ScannerStatus.SUCCESS
    assert res.findings_count >= 1
    assert "MIIEowIBAAKCAQEAvFAKE" not in res.findings[0].description


def test_real_syft_generates_sbom(tmp_path: Path):
    if not scanners.locate_scanner_binary("syft"):
        pytest.skip("syft not installed")
    (tmp_path / "requirements.txt").write_text("requests==2.31.0\n", encoding="utf-8")
    cfg = Settings(workspace_root=tmp_path)
    summary, res = scanners.generate_sbom(tmp_path, settings=cfg)
    assert res.status == ScannerStatus.SUCCESS
    assert summary.generated is True
    assert summary.total_packages >= 1
