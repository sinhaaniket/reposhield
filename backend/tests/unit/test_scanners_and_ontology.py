"""Unit tests for scanner JSON normalizers, repo inspector, and RDFLib OWL ontology."""

from __future__ import annotations

from pathlib import Path

from rdflib import Graph

from app.models.domain import (
    FindingCategory,
    FindingSource,
    NormalizedFinding,
    Severity,
    ValidatedFinding,
    ValidationStatus,
)
from app.ontology.knowledge_graph import SecurityKnowledgeGraph, build_ontology_for_audit
from app.tools.repo_inspector import (
    discover_dependencies,
    inspect_repository,
    parse_direct_dependencies,
)
from app.tools.scanners import (
    parse_cyclonedx_sbom,
    parse_gitleaks_output,
    parse_osv_output,
    parse_semgrep_output,
    parse_trivy_output,
)


def test_repo_inspector_and_direct_deps(tmp_path: Path):
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "main.py").write_text("from fastapi import FastAPI\n", encoding="utf-8")
    (tmp_path / "requirements.txt").write_text("fastapi==0.115.0\nrequests>=2.31.0\n", encoding="utf-8")
    (tmp_path / "package.json").write_text('{"dependencies": {"express": "^4.18.0"}}', encoding="utf-8")
    (tmp_path / "Dockerfile").write_text("FROM python:3.12-slim\n", encoding="utf-8")

    analysis = inspect_repository(tmp_path, repository_url="https://github.com/org/demo", owner="org", name="demo")
    assert analysis.total_files == 4
    assert "Python" in analysis.languages
    assert "FastAPI" in analysis.frameworks
    assert "Express" in analysis.frameworks
    assert "app/main.py" in analysis.entry_points

    manifests = discover_dependencies(tmp_path)
    assert len(manifests) == 2

    direct = parse_direct_dependencies(tmp_path)
    assert ("pypi", "fastapi") in direct
    assert ("pypi", "requests") in direct
    assert ("npm", "express") in direct


def test_parse_semgrep_output(tmp_path: Path):
    raw = {
        "results": [
            {
                "check_id": "python.sqli",
                "path": str(tmp_path / "app.py"),
                "start": {"line": 10},
                "end": {"line": 10},
                "extra": {
                    "severity": "ERROR",
                    "message": "SQL injection risk",
                    "lines": 'cur.execute(f"SELECT {x}")',
                    "metadata": {"cwe": "CWE-89", "fix": "Use parameterized query."},
                },
            }
        ]
    }
    findings = parse_semgrep_output(raw, tmp_path)
    assert len(findings) == 1
    assert findings[0].severity == Severity.HIGH
    assert findings[0].cwe_ids == ["CWE-89"]
    assert findings[0].file_path == "app.py"


def test_parse_gitleaks_redacts_secret(tmp_path: Path):
    raw = [
        {
            "RuleID": "aws-access-token",
            "Description": "AWS key detected",
            "File": str(tmp_path / "config.py"),
            "StartLine": 3,
            "Secret": "AKIA_FAKE_RAW_SECRET_VALUE_9999",
            "Entropy": 4.2,
        }
    ]
    findings = parse_gitleaks_output(raw, tmp_path)
    assert len(findings) == 1
    assert findings[0].category == FindingCategory.SECRET
    assert "AKIA_FAKE_RAW_SECRET_VALUE_9999" not in findings[0].description


def test_parse_osv_and_trivy_and_cross_scanner_fingerprint(tmp_path: Path):
    direct = {("pypi", "requests")}
    osv_raw = {
        "results": [
            {
                "source": {"path": str(tmp_path / "requirements.txt")},
                "packages": [
                    {
                        "package": {"name": "requests", "version": "2.19.1", "ecosystem": "PyPI"},
                        "vulnerabilities": [
                            {
                                "id": "GHSA-j8r2-6x86-q33q",
                                "aliases": ["CVE-2018-18074"],
                                "summary": "Redirect credential leak",
                                "database_specific": {"severity": "HIGH"},
                                "affected": [{"package": {"name": "requests"}, "ranges": [{"events": [{"introduced": "0"}, {"fixed": "2.20.0"}]}]}],
                            }
                        ],
                    }
                ],
            }
        ]
    }
    trivy_raw = {
        "Results": [
            {
                "Target": "requirements.txt",
                "Type": "pip",
                "Vulnerabilities": [
                    {
                        "VulnerabilityID": "CVE-2018-18074",
                        "PkgName": "requests",
                        "InstalledVersion": "2.19.1",
                        "FixedVersion": "2.20.0",
                        "Severity": "HIGH",
                        "Title": "requests redirect leak",
                    }
                ],
            }
        ]
    }
    osv_f = parse_osv_output(osv_raw, tmp_path, direct_deps=direct)
    trivy_f = parse_trivy_output(trivy_raw, tmp_path, direct_deps=direct)
    assert len(osv_f) == 1 and len(trivy_f) == 1
    # Both scanners produce identical fingerprints so validation deduplicates them cleanly.
    assert osv_f[0].fingerprint == trivy_f[0].fingerprint
    assert osv_f[0].dependency is not None
    assert osv_f[0].dependency.dependency_type == "direct"
    assert osv_f[0].dependency.fixed_version == "2.20.0"


def test_parse_cyclonedx_sbom():
    raw = {
        "components": [
            {"name": "requests", "version": "2.31.0", "purl": "pkg:pypi/requests@2.31.0", "type": "library"},
            {"name": "urllib3", "version": "2.0.7", "purl": "pkg:pypi/urllib3@2.0.7", "type": "library"},
        ]
    }
    sbom = parse_cyclonedx_sbom(raw, direct_deps={("pypi", "requests")})
    assert sbom.generated is True
    assert sbom.total_packages == 2
    assert sbom.packages[0].direct is True
    assert sbom.packages[1].direct is False


def test_ontology_turtle_and_sparql(tmp_path: Path):
    analysis = inspect_repository(tmp_path, repository_url="https://github.com/org/demo", name="demo")
    finding = NormalizedFinding(
        finding_id="osv-123",
        fingerprint="abc",
        title="requests CVE-2018-18074",
        description="Redirect leak",
        category=FindingCategory.DEPENDENCY,
        severity=Severity.HIGH,
        source=FindingSource.OSV_SCANNER,
        file_path="requirements.txt",
        cve_ids=["CVE-2018-18074"],
        cwe_ids=["CWE-200"],
        dependency={
            "package_name": "requests",
            "installed_version": "2.19.1",
            "ecosystem": "PyPI",
            "dependency_type": "direct",
            "fixed_version": "2.20.0",
        },
    )
    vf = ValidatedFinding(finding=finding, validation_status=ValidationStatus.CONFIRMED, confidence=0.95)
    summary = build_ontology_for_audit("audit_test", analysis, None, [vf], export_dir=tmp_path)
    ttl_path = Path(summary["turtle_path"])
    assert ttl_path.is_file()
    assert summary["triple_count"] > 20

    # Round-trip parse Turtle back into RDFLib to prove valid syntax.
    g = Graph()
    g.parse(str(ttl_path), format="turtle")
    assert len(g) == summary["triple_count"]

    kg = SecurityKnowledgeGraph()
    repo_uri = kg.add_repository(analysis)
    kg.add_findings(repo_uri, [vf])
    hits = kg.query_vulnerable_packages()
    assert hits == [{"package": "requests@2.19.1", "vulnerability": "CVE-2018-18074"}]
