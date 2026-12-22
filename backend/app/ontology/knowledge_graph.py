"""RDFLib OWL-compatible security ontology and knowledge graph builder."""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any

from rdflib import OWL, RDF, RDFS, XSD, Graph, Literal, Namespace

from app.models.domain import RepositoryAnalysis, SBOMSummary, ValidatedFinding

RS_NS = Namespace("https://reposhield.local/ontology#")

OWL_CLASSES: tuple[str, ...] = (
    "Repository",
    "Module",
    "File",
    "Package",
    "Vulnerability",
    "CVE",
    "CWE",
    "SecurityFinding",
    "DependencyRelationship",
)

OWL_OBJECT_PROPERTIES: tuple[tuple[str, str, str], ...] = (
    ("containsModule", "Repository", "Module"),
    ("containsFile", "Module", "File"),
    ("dependsOn", "Repository", "Package"),
    ("hasDependencyRelationship", "Repository", "DependencyRelationship"),
    ("targetsPackage", "DependencyRelationship", "Package"),
    ("hasVulnerability", "Package", "Vulnerability"),
    ("affectsPackage", "Vulnerability", "Package"),
    ("belongsTo", "Vulnerability", "CWE"),
    ("affectsFile", "SecurityFinding", "File"),
    ("reportsVulnerability", "SecurityFinding", "Vulnerability"),
)


def _safe_id(value: str) -> str:
    slug = "".join(ch if ch.isalnum() else "_" for ch in value.strip())[:48].strip("_")
    digest = hashlib.sha256(value.encode("utf-8")).hexdigest()[:8]
    return f"{slug}_{digest}" if slug else digest


class SecurityKnowledgeGraph:
    """OWL-compatible RDF graph modeling repositories, packages, vulnerabilities, CWEs, and findings."""

    def __init__(self) -> None:
        self.graph = Graph()
        self.graph.bind("rs", RS_NS)
        self.graph.bind("owl", OWL)
        self.graph.bind("rdfs", RDFS)
        self._init_schema()

    def _init_schema(self) -> None:
        ontology_uri = RS_NS["RepoShieldOntology"]
        self.graph.add((ontology_uri, RDF.type, OWL.Ontology))
        self.graph.add((ontology_uri, RDFS.label, Literal("RepoShield Security Ontology")))

        for cls_name in OWL_CLASSES:
            cls_uri = RS_NS[cls_name]
            self.graph.add((cls_uri, RDF.type, OWL.Class))
            self.graph.add((cls_uri, RDFS.label, Literal(cls_name)))

        # CVE and CWE are specializations of Vulnerability/classification concepts.
        self.graph.add((RS_NS["CVE"], RDFS.subClassOf, RS_NS["Vulnerability"]))

        for prop_name, domain, rng in OWL_OBJECT_PROPERTIES:
            prop_uri = RS_NS[prop_name]
            self.graph.add((prop_uri, RDF.type, OWL.ObjectProperty))
            self.graph.add((prop_uri, RDFS.domain, RS_NS[domain]))
            self.graph.add((prop_uri, RDFS.range, RS_NS[rng]))

    def add_repository(self, analysis: RepositoryAnalysis) -> Any:
        repo_uri = RS_NS[f"repo_{_safe_id(analysis.repository_url or analysis.name)}"]
        self.graph.add((repo_uri, RDF.type, RS_NS["Repository"]))
        self.graph.add((repo_uri, RDFS.label, Literal(analysis.name or analysis.repository_url)))
        self.graph.add((repo_uri, RS_NS["repositoryUrl"], Literal(analysis.repository_url, datatype=XSD.anyURI)))
        self.graph.add((repo_uri, RS_NS["totalFiles"], Literal(analysis.total_files, datatype=XSD.integer)))
        if analysis.commit_sha:
            self.graph.add((repo_uri, RS_NS["commitSha"], Literal(analysis.commit_sha)))

        for mod_name in analysis.important_modules:
            mod_uri = RS_NS[f"mod_{_safe_id(f'{analysis.name}/{mod_name}')}"]
            self.graph.add((mod_uri, RDF.type, RS_NS["Module"]))
            self.graph.add((mod_uri, RDFS.label, Literal(mod_name)))
            self.graph.add((repo_uri, RS_NS["containsModule"], mod_uri))

        for rel_path in [*analysis.entry_points, *analysis.config_files]:
            self.add_file(repo_uri, rel_path)
        return repo_uri

    def add_file(self, repo_uri: Any, rel_path: str) -> Any:
        file_uri = RS_NS[f"file_{_safe_id(rel_path)}"]
        self.graph.add((file_uri, RDF.type, RS_NS["File"]))
        self.graph.add((file_uri, RDFS.label, Literal(rel_path)))
        mod_name = rel_path.split("/", 1)[0] if "/" in rel_path else "(root)"
        mod_uri = RS_NS[f"mod_{_safe_id(mod_name)}"]
        self.graph.add((mod_uri, RDF.type, RS_NS["Module"]))
        self.graph.add((mod_uri, RDFS.label, Literal(mod_name)))
        self.graph.add((repo_uri, RS_NS["containsModule"], mod_uri))
        self.graph.add((mod_uri, RS_NS["containsFile"], file_uri))
        return file_uri

    def add_package(
        self,
        repo_uri: Any,
        name: str,
        version: str,
        ecosystem: str,
        dependency_type: str = "unknown",
    ) -> Any:
        pkg_key = f"{ecosystem}:{name}@{version}"
        pkg_uri = RS_NS[f"pkg_{_safe_id(pkg_key)}"]
        self.graph.add((pkg_uri, RDF.type, RS_NS["Package"]))
        self.graph.add((pkg_uri, RDFS.label, Literal(f"{name}@{version}")))
        self.graph.add((pkg_uri, RS_NS["ecosystem"], Literal(ecosystem)))
        self.graph.add((pkg_uri, RS_NS["version"], Literal(version)))
        self.graph.add((repo_uri, RS_NS["dependsOn"], pkg_uri))

        rel_uri = RS_NS[f"deprel_{_safe_id(pkg_key)}"]
        self.graph.add((rel_uri, RDF.type, RS_NS["DependencyRelationship"]))
        self.graph.add((rel_uri, RS_NS["dependencyType"], Literal(dependency_type)))
        self.graph.add((repo_uri, RS_NS["hasDependencyRelationship"], rel_uri))
        self.graph.add((rel_uri, RS_NS["targetsPackage"], pkg_uri))
        return pkg_uri

    def add_sbom(self, repo_uri: Any, sbom: SBOMSummary | None) -> None:
        if not sbom:
            return
        for pkg in sbom.packages[:500]:
            dep_type = "direct" if pkg.direct is True else ("transitive" if pkg.direct is False else "unknown")
            self.add_package(repo_uri, pkg.name, pkg.version, pkg.ecosystem, dependency_type=dep_type)

    def add_findings(self, repo_uri: Any, validated_findings: list[ValidatedFinding]) -> None:
        for vf in validated_findings:
            f = vf.finding
            finding_uri = RS_NS[f"finding_{_safe_id(f.finding_id)}"]
            self.graph.add((finding_uri, RDF.type, RS_NS["SecurityFinding"]))
            self.graph.add((finding_uri, RDFS.label, Literal(f.title)))
            self.graph.add((finding_uri, RS_NS["severity"], Literal(f.severity.value)))
            self.graph.add((finding_uri, RS_NS["validationStatus"], Literal(vf.validation_status.value)))
            self.graph.add((finding_uri, RS_NS["confidence"], Literal(vf.confidence, datatype=XSD.float)))
            self.graph.add((finding_uri, RS_NS["isAiSuggested"], Literal(f.is_ai_suggested, datatype=XSD.boolean)))

            if f.file_path:
                file_uri = self.add_file(repo_uri, f.file_path)
                self.graph.add((finding_uri, RS_NS["affectsFile"], file_uri))

            cwe_uris = []
            for cwe in f.cwe_ids:
                cwe_norm = cwe.upper()
                cwe_uri = RS_NS[cwe_norm.replace("-", "_")]
                self.graph.add((cwe_uri, RDF.type, RS_NS["CWE"]))
                self.graph.add((cwe_uri, RDFS.label, Literal(cwe_norm)))
                cwe_uris.append(cwe_uri)

            vuln_uris = []
            for cve in f.cve_ids:
                cve_uri = RS_NS[f"vuln_{_safe_id(cve)}"]
                self.graph.add((cve_uri, RDF.type, RS_NS["CVE"]))
                self.graph.add((cve_uri, RDF.type, RS_NS["Vulnerability"]))
                self.graph.add((cve_uri, RDFS.label, Literal(cve)))
                vuln_uris.append(cve_uri)
            for ghsa in f.ghsa_ids:
                ghsa_uri = RS_NS[f"vuln_{_safe_id(ghsa)}"]
                self.graph.add((ghsa_uri, RDF.type, RS_NS["Vulnerability"]))
                self.graph.add((ghsa_uri, RDFS.label, Literal(ghsa)))
                vuln_uris.append(ghsa_uri)
            if not vuln_uris and f.rule_id:
                v_uri = RS_NS[f"vuln_{_safe_id(f.rule_id)}"]
                self.graph.add((v_uri, RDF.type, RS_NS["Vulnerability"]))
                self.graph.add((v_uri, RDFS.label, Literal(f.rule_id)))
                vuln_uris.append(v_uri)

            for v_uri in vuln_uris:
                self.graph.add((finding_uri, RS_NS["reportsVulnerability"], v_uri))
                for cwe_uri in cwe_uris:
                    self.graph.add((v_uri, RS_NS["belongsTo"], cwe_uri))

            if f.dependency:
                d = f.dependency
                pkg_uri = self.add_package(
                    repo_uri,
                    d.package_name,
                    d.installed_version,
                    d.ecosystem,
                    dependency_type=d.dependency_type,
                )
                for v_uri in vuln_uris:
                    self.graph.add((pkg_uri, RS_NS["hasVulnerability"], v_uri))
                    self.graph.add((v_uri, RS_NS["affectsPackage"], pkg_uri))

    def serialize_turtle(self, output_path: Path | None = None) -> str:
        ttl = self.graph.serialize(format="turtle")
        if output_path is not None:
            output_path.parent.mkdir(parents=True, exist_ok=True)
            output_path.write_text(ttl, encoding="utf-8")
        return ttl

    def summary(self, turtle_path: str | None = None) -> dict[str, Any]:
        counts: dict[str, int] = {}
        for cls_name in OWL_CLASSES:
            counts[cls_name] = len(list(self.graph.subjects(RDF.type, RS_NS[cls_name])))
        return {
            "triple_count": len(self.graph),
            "entity_counts": counts,
            "turtle_path": turtle_path,
        }

    def query_vulnerable_packages(self) -> list[dict[str, str]]:
        sparql = """
        PREFIX rs: <https://reposhield.local/ontology#>
        PREFIX rdfs: <http://www.w3.org/2000/01/rdf-schema#>
        SELECT DISTINCT ?pkgLabel ?vulnLabel WHERE {
            ?pkg a rs:Package ;
                 rdfs:label ?pkgLabel ;
                 rs:hasVulnerability ?vuln .
            ?vuln rdfs:label ?vulnLabel .
        }
        ORDER BY ?pkgLabel ?vulnLabel
        """
        return [
            {"package": str(row[0]), "vulnerability": str(row[1])}
            for row in self.graph.query(sparql)
        ]


def build_ontology_for_audit(
    audit_id: str,
    analysis: RepositoryAnalysis | None,
    sbom: SBOMSummary | None,
    validated_findings: list[ValidatedFinding],
    *,
    export_dir: Path | None = None,
) -> dict[str, Any]:
    """Construct and optionally export an OWL-compatible Turtle graph for an audit."""
    kg = SecurityKnowledgeGraph()
    repo_analysis = analysis or RepositoryAnalysis(repository_url=f"audit://{audit_id}", name=audit_id)
    repo_uri = kg.add_repository(repo_analysis)
    kg.add_sbom(repo_uri, sbom)
    kg.add_findings(repo_uri, validated_findings)

    turtle_path_str: str | None = None
    if export_dir is not None:
        out = export_dir / f"{audit_id}.ttl"
        kg.serialize_turtle(out)
        turtle_path_str = str(out)
    else:
        kg.serialize_turtle()

    return kg.summary(turtle_path=turtle_path_str)
