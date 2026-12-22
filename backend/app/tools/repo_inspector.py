"""Repository inspection, language/framework detection, dependency discovery, and OSV lookup."""

from __future__ import annotations

import json
import os
import re
import tomllib
from collections import Counter
from pathlib import Path
from typing import Any

import httpx

from app.models.domain import DependencyManifest, RepositoryAnalysis
from app.services.security import get_directory_size_bytes

# Directories ignored during structural inspection.
SKIP_DIRS = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "node_modules",
        ".venv",
        "venv",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        "dist",
        "build",
        ".next",
        "target",
    }
)

EXTENSION_TO_LANGUAGE: dict[str, str] = {
    ".py": "Python",
    ".js": "JavaScript",
    ".mjs": "JavaScript",
    ".cjs": "JavaScript",
    ".jsx": "JavaScript",
    ".ts": "TypeScript",
    ".tsx": "TypeScript",
    ".java": "Java",
    ".go": "Go",
    ".rs": "Rust",
    ".rb": "Ruby",
    ".php": "PHP",
    ".cs": "C#",
    ".c": "C",
    ".cpp": "C++",
    ".h": "C/C++ Header",
    ".sh": "Shell",
    ".ps1": "PowerShell",
    ".yml": "YAML",
    ".yaml": "YAML",
    ".json": "JSON",
    ".toml": "TOML",
    ".xml": "XML",
    ".sql": "SQL",
    ".tf": "Terraform",
    ".md": "Markdown",
    ".html": "HTML",
    ".css": "CSS",
}

# Known dependency manifests and lockfiles.
MANIFEST_SPECS: dict[str, tuple[str, bool]] = {
    "requirements.txt": ("PyPI", False),
    "requirements-dev.txt": ("PyPI", False),
    "pyproject.toml": ("PyPI", False),
    "setup.py": ("PyPI", False),
    "setup.cfg": ("PyPI", False),
    "pipfile": ("PyPI", False),
    "pipfile.lock": ("PyPI", True),
    "poetry.lock": ("PyPI", True),
    "uv.lock": ("PyPI", True),
    "package.json": ("npm", False),
    "package-lock.json": ("npm", True),
    "yarn.lock": ("npm", True),
    "pnpm-lock.yaml": ("npm", True),
    "pom.xml": ("Maven", False),
    "build.gradle": ("Gradle", False),
    "build.gradle.kts": ("Gradle", False),
    "go.mod": ("Go", False),
    "go.sum": ("Go", True),
    "cargo.toml": ("crates.io", False),
    "cargo.lock": ("crates.io", True),
    "gemfile": ("RubyGems", False),
    "gemfile.lock": ("RubyGems", True),
    "composer.json": ("Packagist", False),
    "composer.lock": ("Packagist", True),
}

CONFIG_FILENAMES = frozenset(
    {
        "dockerfile",
        "docker-compose.yml",
        "docker-compose.yaml",
        ".env.example",
        "pyproject.toml",
        "tsconfig.json",
        "nginx.conf",
        "terraform.tfvars",
        "settings.py",
        "config.py",
        "config.yaml",
        "config.yml",
        "config.json",
        ".github/workflows",
    }
)

ENTRY_POINT_FILENAMES = frozenset(
    {
        "main.py",
        "app.py",
        "server.py",
        "manage.py",
        "wsgi.py",
        "asgi.py",
        "index.js",
        "server.js",
        "app.js",
        "index.ts",
        "main.ts",
        "main.go",
        "main.rs",
    }
)

_FRAMEWORK_HINTS: dict[str, str] = {
    "fastapi": "FastAPI",
    "django": "Django",
    "flask": "Flask",
    "starlette": "Starlette",
    "langgraph": "LangGraph",
    "langchain": "LangChain",
    "express": "Express",
    "next": "Next.js",
    "react": "React",
    "vue": "Vue",
    "angular": "Angular",
    "spring-boot": "Spring Boot",
    "gin": "Gin",
    "actix-web": "Actix",
}

_REQ_LINE_RE = re.compile(r"^\s*([A-Za-z0-9_.\-]+)(?:\[[^\]]+\])?\s*(?:==|~=|>=|<=|!=|>|<)?\s*([^\s;#]+)?")


def _iter_repo_files(workspace: Path, max_files: int = 10000) -> list[Path]:
    files: list[Path] = []
    for root, dirs, filenames in os.walk(workspace, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS and not (Path(root) / d).is_symlink())
        for fname in sorted(filenames):
            fpath = Path(root) / fname
            if fpath.is_symlink():
                continue
            files.append(fpath)
            if len(files) >= max_files:
                return files
    return files


def discover_dependencies(workspace_path: str | Path) -> list[DependencyManifest]:
    """Discover dependency manifest and lock files inside ``workspace_path``."""
    workspace = Path(workspace_path).resolve()
    manifests: list[DependencyManifest] = []
    for fpath in _iter_repo_files(workspace):
        lower_name = fpath.name.lower()
        rel = fpath.relative_to(workspace).as_posix()
        if lower_name in MANIFEST_SPECS:
            ecosystem, is_lockfile = MANIFEST_SPECS[lower_name]
            manifests.append(
                DependencyManifest(
                    path=rel,
                    ecosystem=ecosystem,
                    manifest_type=fpath.name,
                    is_lockfile=is_lockfile,
                )
            )
        elif re.match(r"^requirements.*\.txt$", lower_name):
            manifests.append(
                DependencyManifest(
                    path=rel,
                    ecosystem="PyPI",
                    manifest_type=fpath.name,
                    is_lockfile=False,
                )
            )
    return manifests


def parse_direct_dependencies(workspace_path: str | Path) -> set[tuple[str, str]]:
    """Extract lowercase ``(ecosystem, package_name)`` pairs for declared direct dependencies."""
    workspace = Path(workspace_path).resolve()
    direct: set[tuple[str, str]] = set()

    for manifest in discover_dependencies(workspace):
        fpath = workspace / manifest.path
        if manifest.is_lockfile:
            continue
        try:
            text = fpath.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue

        lower_name = fpath.name.lower()
        if lower_name == "package.json":
            try:
                data = json.loads(text)
            except json.JSONDecodeError:
                continue
            for section in ("dependencies", "devDependencies", "optionalDependencies"):
                deps = data.get(section)
                if isinstance(deps, dict):
                    for pkg in deps:
                        direct.add(("npm", pkg.lower()))
        elif lower_name.startswith("requirements") and lower_name.endswith(".txt"):
            for line in text.splitlines():
                stripped = line.strip()
                if not stripped or stripped.startswith(("#", "-")):
                    continue
                match = _REQ_LINE_RE.match(stripped)
                if match:
                    direct.add(("pypi", _normalize_pypi_name(match.group(1))))
        elif lower_name == "pyproject.toml":
            try:
                data = tomllib.loads(text)
            except tomllib.TOMLDecodeError:
                continue
            project_deps = data.get("project", {}).get("dependencies", [])
            if isinstance(project_deps, list):
                for item in project_deps:
                    match = _REQ_LINE_RE.match(str(item))
                    if match:
                        direct.add(("pypi", _normalize_pypi_name(match.group(1))))
            poetry_deps = data.get("tool", {}).get("poetry", {}).get("dependencies", {})
            if isinstance(poetry_deps, dict):
                for pkg in poetry_deps:
                    if pkg.lower() != "python":
                        direct.add(("pypi", _normalize_pypi_name(pkg)))
        elif lower_name == "go.mod":
            for line in text.splitlines():
                stripped = line.strip()
                if stripped.startswith("require ") and "(" not in stripped:
                    parts = stripped.split()
                    if len(parts) >= 2:
                        direct.add(("go", parts[1].lower()))
    return direct


def _normalize_pypi_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _detect_frameworks(workspace: Path, manifests: list[DependencyManifest]) -> list[str]:
    found: set[str] = set()
    for manifest in manifests:
        if manifest.is_lockfile:
            continue
        try:
            content = (workspace / manifest.path).read_text(encoding="utf-8", errors="ignore").lower()
        except OSError:
            continue
        for needle, label in _FRAMEWORK_HINTS.items():
            if re.search(rf"(?<![a-z0-9]){re.escape(needle)}(?![a-z0-9])", content):
                found.add(label)
    return sorted(found)


def inspect_repository(
    workspace_path: str | Path,
    *,
    repository_url: str = "",
    owner: str = "",
    name: str = "",
    commit_sha: str = "",
) -> RepositoryAnalysis:
    """Create a structured ``RepositoryAnalysis`` inventory for ``workspace_path``."""
    workspace = Path(workspace_path).resolve()
    files = _iter_repo_files(workspace)
    lang_counts: Counter[str] = Counter()
    config_files: list[str] = []
    entry_points: list[str] = []
    modules: Counter[str] = Counter()

    for fpath in files:
        rel = fpath.relative_to(workspace).as_posix()
        lower_name = fpath.name.lower()
        ext = fpath.suffix.lower()

        if ext in EXTENSION_TO_LANGUAGE:
            lang_counts[EXTENSION_TO_LANGUAGE[ext]] += 1
        elif lower_name == "dockerfile":
            lang_counts["Dockerfile"] += 1

        if (
            lower_name in CONFIG_FILENAMES
            or rel.startswith(".github/workflows/")
            or lower_name.startswith("docker-compose")
            or lower_name.endswith((".tf", ".tfvars"))
        ):
            config_files.append(rel)

        if lower_name in ENTRY_POINT_FILENAMES:
            entry_points.append(rel)

        parts = rel.split("/")
        if len(parts) > 1:
            modules[parts[0]] += 1
        else:
            modules["(root)"] += 1

    manifests = discover_dependencies(workspace)
    frameworks = _detect_frameworks(workspace, manifests)
    size_bytes = get_directory_size_bytes(workspace)

    top_langs = [lang for lang, _ in lang_counts.most_common(5)]
    summary = (
        f"Indexed {len(files)} files ({round(size_bytes / 1024, 1)} KB). "
        f"Primary languages: {', '.join(top_langs) if top_langs else 'unknown'}. "
        f"Discovered {len(manifests)} dependency manifest/lock file(s)."
    )

    return RepositoryAnalysis(
        repository_url=repository_url,
        owner=owner,
        name=name or workspace.name,
        commit_sha=commit_sha,
        total_files=len(files),
        total_size_bytes=size_bytes,
        languages=dict(lang_counts.most_common()),
        frameworks=frameworks,
        dependency_manifests=manifests,
        config_files=sorted(set(config_files))[:50],
        entry_points=sorted(set(entry_points))[:30],
        important_modules=[m for m, _ in modules.most_common(20)],
        summary=summary,
    )


def lookup_osv_vulnerability(
    package_name: str,
    version: str,
    ecosystem: str = "",
    *,
    timeout_seconds: int = 15,
) -> dict[str, Any]:
    """Query the public OSV API for known advisories affecting a package version.

    Never invents vulnerability details — returns exact API matches or explicit error metadata.
    """
    if not package_name or not version:
        return {"found": False, "vulnerabilities": [], "error": "package_name and version are required"}

    payload: dict[str, Any] = {
        "package": {"name": package_name},
        "version": version,
    }
    if ecosystem:
        payload["package"]["ecosystem"] = _normalize_osv_ecosystem(ecosystem)

    try:
        with httpx.Client(timeout=timeout_seconds) as client:
            resp = client.post("https://api.osv.dev/v1/query", json=payload)
            resp.raise_for_status()
            data = resp.json()
    except Exception as exc:  # noqa: BLE001
        return {
            "found": False,
            "package": package_name,
            "version": version,
            "ecosystem": ecosystem,
            "vulnerabilities": [],
            "error": f"OSV lookup failed: {type(exc).__name__}: {exc}",
        }

    vulns = data.get("vulns") or []
    simplified: list[dict[str, Any]] = []
    for v in vulns[:20]:
        aliases = v.get("aliases") or []
        fixed = _extract_osv_fixed_version(v, package_name)
        refs = [r.get("url", "") for r in (v.get("references") or []) if r.get("url")][:5]
        simplified.append(
            {
                "id": v.get("id", ""),
                "summary": v.get("summary", ""),
                "aliases": aliases,
                "fixed_version": fixed,
                "references": refs,
                "source": "https://api.osv.dev",
            }
        )

    return {
        "found": bool(simplified),
        "package": package_name,
        "version": version,
        "ecosystem": payload["package"].get("ecosystem", ""),
        "count": len(simplified),
        "vulnerabilities": simplified,
        "error": None,
    }


def _normalize_osv_ecosystem(ecosystem: str) -> str:
    mapping = {
        "pypi": "PyPI",
        "python": "PyPI",
        "npm": "npm",
        "node": "npm",
        "maven": "Maven",
        "go": "Go",
        "golang": "Go",
        "crates.io": "crates.io",
        "rust": "crates.io",
        "rubygems": "RubyGems",
        "packagist": "Packagist",
    }
    return mapping.get(ecosystem.lower(), ecosystem)


def _extract_osv_fixed_version(vuln: dict[str, Any], package_name: str) -> str:
    target = package_name.lower()
    for affected in vuln.get("affected") or []:
        pkg_name = str(affected.get("package", {}).get("name", "")).lower()
        if pkg_name and pkg_name != target:
            continue
        for rng in affected.get("ranges") or []:
            for event in rng.get("events") or []:
                fixed = event.get("fixed")
                if fixed:
                    return str(fixed)
    return ""
