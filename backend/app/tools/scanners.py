"""Pluggable security scanner adapters and normalizers.

Supports both ``local`` subprocess execution (Windows/Linux native CLIs) and
``docker`` container isolation mode. Never fabricates scanner results: missing
binaries or failed executions are reported explicitly via ``ScannerStatus``.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any

from app.config.logging import get_logger, log_event, redact_secrets
from app.config.settings import Settings, get_settings
from app.models.domain import (
    DependencyInfo,
    FailureClass,
    FindingCategory,
    FindingSource,
    NormalizedFinding,
    SBOMPackage,
    SBOMSummary,
    ScannerExecutionResult,
    ScannerStatus,
    Severity,
)
from app.services.security import build_minimal_env, validate_workspace_path
from app.tools.repo_inspector import _normalize_pypi_name, parse_direct_dependencies

logger = get_logger(__name__)

_BINARY_CANDIDATES: dict[str, tuple[str, ...]] = {
    "semgrep": ("semgrep", "semgrep.exe"),
    "gitleaks": ("gitleaks", "gitleaks.exe"),
    "osv-scanner": ("osv-scanner", "osv-scanner.exe", "osv-scanner_windows_amd64.exe"),
    "trivy": ("trivy", "trivy.exe"),
    "syft": ("syft", "syft.exe"),
}

_DOCKER_IMAGES: dict[str, str] = {
    "semgrep": "semgrep/semgrep:latest",
    "gitleaks": "zricethezav/gitleaks:latest",
    "osv-scanner": "ghcr.io/google/osv-scanner:latest",
    "trivy": "aquasec/trivy:latest",
    "syft": "anchore/syft:latest",
}


def compute_fingerprint(*parts: str) -> str:
    joined = "|".join(str(p).strip().lower() for p in parts)
    return hashlib.sha256(joined.encode("utf-8")).hexdigest()[:20]


def make_finding_id(source: str, fingerprint: str) -> str:
    return f"{source}-{fingerprint[:12]}"


def locate_scanner_binary(scanner: str, settings: Settings | None = None) -> str | None:
    """Locate a scanner executable from explicit config, PATH, or WinGet directories."""
    cfg = settings or get_settings()
    override_map = {
        "semgrep": cfg.semgrep_bin,
        "gitleaks": cfg.gitleaks_bin,
        "osv-scanner": cfg.osv_scanner_bin,
        "trivy": cfg.trivy_bin,
        "syft": cfg.syft_bin,
    }
    override = (override_map.get(scanner) or "").strip()
    if override and Path(override).is_file():
        return override

    names = _BINARY_CANDIDATES.get(scanner, (scanner,))
    for name in names:
        found = shutil.which(name)
        if found:
            return found

    # Check common Windows WinGet links/packages directories (handles stale process PATH).
    local_app_data = os.environ.get("LOCALAPPDATA")
    if local_app_data:
        winget_links = Path(local_app_data) / "Microsoft" / "WinGet" / "Links"
        for name in names:
            candidate = winget_links / name
            if candidate.is_file():
                return str(candidate)
        winget_pkgs = Path(local_app_data) / "Microsoft" / "WinGet" / "Packages"
        if winget_pkgs.is_dir():
            for name in names:
                for hit in winget_pkgs.glob(f"*/{name}"):
                    if hit.is_file():
                        return str(hit)
                for hit in winget_pkgs.glob(f"*/*/{name}"):
                    if hit.is_file():
                        return str(hit)
    return None


def _run_subprocess(
    cmd: list[str],
    *,
    timeout: int,
    max_retries: int = 0,
    cwd: Path | None = None,
) -> tuple[subprocess.CompletedProcess[str] | None, float, int, str | None, bool]:
    """Execute a command safely with ``shell=False``, minimal env, timeout, and retries."""
    env = build_minimal_env()
    start = time.perf_counter()
    last_err: str | None = None
    timed_out = False

    for attempt in range(max_retries + 1):
        try:
            proc = subprocess.run(
                cmd,
                cwd=str(cwd) if cwd else None,
                env=env,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=timeout,
                shell=False,
                check=False,
                encoding="utf-8",
                errors="replace",
            )
            duration_ms = round((time.perf_counter() - start) * 1000, 2)
            return proc, duration_ms, attempt, None, False
        except subprocess.TimeoutExpired:
            timed_out = True
            last_err = f"Command timed out after {timeout}s."
        except OSError as exc:
            last_err = f"{type(exc).__name__}: {exc}"
        if attempt < max_retries:
            time.sleep(min(2**attempt, 3))

    duration_ms = round((time.perf_counter() - start) * 1000, 2)
    return None, duration_ms, max_retries, last_err, timed_out


def _docker_mount_path(path: Path) -> str:
    """Return an absolute forward-slash path compatible with Docker Desktop bind mounts."""
    return str(path.resolve()).replace("\\", "/")


def _docker_engine_status() -> tuple[bool, str]:
    docker_bin = shutil.which("docker")
    if not docker_bin:
        return False, "docker executable not found on PATH"
    try:
        proc = subprocess.run(
            [docker_bin, "info", "--format", "{{.ServerVersion}}"],
            env=build_minimal_env(),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=10,
            shell=False,
            check=False,
        )
        if proc.returncode == 0:
            return True, proc.stdout.strip()
        return False, (proc.stderr or "Docker engine is not running").strip()[:200]
    except (subprocess.SubprocessError, OSError) as exc:
        return False, f"{type(exc).__name__}: {exc}"


def _docker_image_present(image: str) -> bool:
    docker_bin = shutil.which("docker")
    if not docker_bin:
        return False
    try:
        proc = subprocess.run(
            [docker_bin, "image", "inspect", image, "--format", "{{.Id}}"],
            env=build_minimal_env(),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=10,
            shell=False,
            check=False,
        )
        return proc.returncode == 0
    except (subprocess.SubprocessError, OSError):
        return False


def _docker_volume_exists(volume_name: str) -> bool:
    docker_bin = shutil.which("docker")
    if not docker_bin:
        return False
    try:
        proc = subprocess.run(
            [docker_bin, "volume", "inspect", volume_name],
            env=build_minimal_env(),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=10,
            shell=False,
            check=False,
        )
        return proc.returncode == 0
    except (subprocess.SubprocessError, OSError):
        return False


def _build_docker_cmd(
    scanner: str,
    workspace: Path,
    inner_args: list[str],
    cfg: Settings,
    *,
    extra_volumes: list[tuple[Path | str, str, str]] | None = None,
    extra_env: dict[str, str] | None = None,
    network_mode: str | None = None,
    read_only_root: bool | None = None,
    tmpfs_mounts: list[str] | None = None,
) -> list[str]:
    """Construct a hardened ``docker run`` command for isolated scanner execution."""
    image = _DOCKER_IMAGES[scanner]
    net = network_mode if network_mode is not None else cfg.docker_network_mode
    ro_root = cfg.docker_read_only_root if read_only_root is None else read_only_root

    cmd = [
        "docker",
        "run",
        "--rm",
        f"--network={net}",
        f"--cpus={cfg.docker_cpu_limit}",
        f"--memory={cfg.docker_memory_limit}",
        f"--pids-limit={cfg.docker_pids_limit}",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
    ]
    if ro_root:
        cmd.append("--read-only")
        for mount in tmpfs_mounts or ["/tmp:rw,noexec,nosuid,size=256m"]:
            cmd.extend(["--tmpfs", mount])

    env_map = {"HOME": "/tmp"}
    if extra_env:
        env_map.update(extra_env)
    for k, v in env_map.items():
        cmd.extend(["-e", f"{k}={v}"])

    # Target repository is always mounted read-only.
    cmd.extend(["-v", f"{_docker_mount_path(workspace)}:/target:ro"])
    for source, container_path, mode in extra_volumes or []:
        src_str = _docker_mount_path(source) if isinstance(source, Path) else str(source)
        cmd.extend(["-v", f"{src_str}:{container_path}:{mode}"])

    cmd.append(image)
    cmd.extend(inner_args)
    return cmd


def _get_binary_version(binary: str, version_args: list[str] | None = None) -> str:
    args = version_args or ["--version"]
    try:
        proc = subprocess.run(
            [binary, *args],
            env=build_minimal_env(),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=10,
            shell=False,
            check=False,
            encoding="utf-8",
            errors="replace",
        )
        out = (proc.stdout or proc.stderr or "").strip().splitlines()
        return out[0][:120] if out else ""
    except (subprocess.SubprocessError, OSError):
        return ""


def check_scanner_availability(settings: Settings | None = None) -> dict[str, dict[str, Any]]:
    """Report availability and versions of all configured scanners."""
    cfg = settings or get_settings()
    report: dict[str, dict[str, Any]] = {}
    docker_bin = shutil.which("docker") if cfg.scanner_runner_mode == "docker" else None
    engine_ok, engine_info = _docker_engine_status() if cfg.scanner_runner_mode == "docker" else (False, "")

    for scanner in ("semgrep", "gitleaks", "osv-scanner", "trivy", "syft"):
        if cfg.scanner_runner_mode == "docker":
            image = _DOCKER_IMAGES[scanner]
            image_pulled = engine_ok and _docker_image_present(image)
            note = ""
            if not engine_ok:
                note = f"Docker engine unavailable: {engine_info}"
            elif not image_pulled:
                note = f"Image not pulled yet. Run: docker pull {image}"
            report[scanner] = {
                "mode": "docker",
                "available": image_pulled,
                "binary": docker_bin,
                "image": image,
                "engine_version": engine_info if engine_ok else "",
                "network_mode": cfg.docker_network_mode,
                "note": note,
            }
            continue

        binary = locate_scanner_binary(scanner, cfg)
        version_args = ["version"] if scanner in ("gitleaks", "syft") else ["--version"]
        version = _get_binary_version(binary, version_args) if binary else ""
        note = ""
        if not binary and scanner == "semgrep" and os.name == "nt":
            note = "Semgrep has no native Windows CLI; install in WSL 2 or run in Docker/Linux CI."
        report[scanner] = {
            "mode": "local",
            "available": binary is not None,
            "binary": binary,
            "version": version,
            "note": note,
        }
    return report


def _map_severity(raw: str | None) -> Severity:
    if not raw:
        return Severity.UNKNOWN
    s = str(raw).strip().upper()
    if s in ("CRITICAL", "CRIT"):
        return Severity.CRITICAL
    if s in ("HIGH", "ERROR"):
        return Severity.HIGH
    if s in ("MEDIUM", "MODERATE", "WARNING", "WARN"):
        return Severity.MEDIUM
    if s in ("LOW", "NOTE"):
        return Severity.LOW
    if s in ("INFO", "INFORMATIONAL"):
        return Severity.INFO
    return Severity.UNKNOWN


def _relative_posix(path_str: str, workspace: Path) -> str:
    if not path_str:
        return ""
    cleaned = path_str.replace("/target/", "").replace("\\", "/")
    try:
        candidate = Path(path_str)
        if candidate.is_absolute():
            return candidate.resolve().relative_to(workspace.resolve()).as_posix()
    except (ValueError, OSError):
        pass
    return cleaned.lstrip("./")


def _extract_cwe_ids(value: Any) -> list[str]:
    text = json.dumps(value) if not isinstance(value, str) else value
    hits = sorted(set(re.findall(r"CWE-\d+", text, flags=re.IGNORECASE)))
    return [h.upper() for h in hits]


# ------------------------------------------------------------------------------
# Semgrep
# ------------------------------------------------------------------------------


def parse_semgrep_output(raw_json: dict[str, Any], workspace: Path) -> list[NormalizedFinding]:
    findings: list[NormalizedFinding] = []
    for item in raw_json.get("results") or []:
        extra = item.get("extra") or {}
        meta = extra.get("metadata") or {}
        rule_id = str(item.get("check_id", "semgrep-rule"))
        file_path = _relative_posix(str(item.get("path", "")), workspace)
        start_line = (item.get("start") or {}).get("line")
        end_line = (item.get("end") or {}).get("line")
        severity = _map_severity(meta.get("severity") or extra.get("severity"))
        message = str(extra.get("message", "Potential insecure code pattern detected."))
        snippet = redact_secrets(str(extra.get("lines", "")))[:600]
        cwe_ids = _extract_cwe_ids(meta.get("cwe"))
        fp = compute_fingerprint("sast", rule_id, file_path, str(start_line or ""))
        findings.append(
            NormalizedFinding(
                finding_id=make_finding_id("semgrep", fp),
                fingerprint=fp,
                title=f"Semgrep: {rule_id.split('.')[-1]}",
                description=message,
                category=FindingCategory.SAST,
                severity=severity,
                source=FindingSource.SEMGREP,
                rule_id=rule_id,
                file_path=file_path,
                start_line=start_line,
                end_line=end_line,
                code_snippet=snippet,
                cwe_ids=cwe_ids,
                remediation=str(meta.get("fix", "")) or "Review code pattern and apply parameterized/validated handling.",
                evidence={"rule_id": rule_id, "metadata": {k: meta[k] for k in ("category", "confidence", "owasp") if k in meta}},
                scanner_sources=[FindingSource.SEMGREP.value],
            )
        )
    return findings


def run_semgrep(workspace_path: str | Path, settings: Settings | None = None) -> ScannerExecutionResult:
    cfg = settings or get_settings()
    workspace = validate_workspace_path(workspace_path, cfg)

    if cfg.scanner_runner_mode == "docker":
        if not shutil.which("docker"):
            return ScannerExecutionResult(
                scanner="semgrep",
                status=ScannerStatus.UNAVAILABLE,
                error_message="Docker executable not found for docker scanner mode.",
                failure_class=FailureClass.TOOL_FAILURE,
            )
        local_rules = Path(__file__).resolve().parents[3] / "scanners" / "semgrep" / "rules.yml"
        extra_vols: list[tuple[Path, str, str]] = []
        if local_rules.is_file():
            extra_vols.append((local_rules, "/rules/rules.yml", "ro"))
            semgrep_args = [
                "semgrep",
                "scan",
                "--config",
                "/rules/rules.yml",
                "--json",
                "--quiet",
                "--metrics=off",
                "--disable-version-check",
                "/target",
            ]
        else:
            semgrep_args = ["semgrep", "scan", "--config", "auto", "--json", "--quiet", "/target"]
        cmd = _build_docker_cmd(
            "semgrep",
            workspace,
            semgrep_args,
            cfg,
            extra_volumes=extra_vols,
            extra_env={
                "SEMGREP_SEND_METRICS": "off",
                "SEMGREP_ENABLE_VERSION_CHECK": "0",
                "SEMGREP_SETTINGS_FILE": "/tmp/semgrep_settings.yml",
                "XDG_CACHE_HOME": "/tmp/.cache",
            },
            tmpfs_mounts=["/tmp:rw,noexec,nosuid,size=256m"],
        )
    else:
        binary = locate_scanner_binary("semgrep", cfg)
        if not binary:
            msg = (
                "semgrep binary not found. On Windows, install semgrep in WSL 2 "
                "or run RepoShield in Docker/Linux CI."
            )
            return ScannerExecutionResult(
                scanner="semgrep",
                status=ScannerStatus.UNAVAILABLE,
                error_message=msg,
                failure_class=FailureClass.TOOL_FAILURE,
            )
        local_rules = Path(__file__).resolve().parents[3] / "scanners" / "semgrep" / "rules.yml"
        config_arg = str(local_rules) if local_rules.is_file() else "auto"
        cmd = [
            binary,
            "scan",
            "--config",
            config_arg,
            "--json",
            "--quiet",
            "--metrics=off",
            "--disable-version-check",
            str(workspace),
        ]

    proc, duration_ms, retries, err, timed_out = _run_subprocess(
        cmd, timeout=max(cfg.scanner_timeout_seconds, 180), max_retries=cfg.scanner_max_retries
    )
    if timed_out:
        return ScannerExecutionResult(
            scanner="semgrep",
            status=ScannerStatus.TIMEOUT,
            duration_ms=duration_ms,
            retry_count=retries,
            error_message=err,
            failure_class=FailureClass.TOOL_FAILURE,
        )
    if proc is None:
        return ScannerExecutionResult(
            scanner="semgrep",
            status=ScannerStatus.FAILED,
            duration_ms=duration_ms,
            retry_count=retries,
            error_message=err,
            failure_class=FailureClass.TOOL_FAILURE,
        )

    if proc.returncode not in (0, 1):
        return ScannerExecutionResult(
            scanner="semgrep",
            status=ScannerStatus.FAILED,
            duration_ms=duration_ms,
            retry_count=retries,
            exit_code=proc.returncode,
            error_message=redact_secrets((proc.stderr or proc.stdout or "")[:500]),
            failure_class=FailureClass.TOOL_FAILURE,
        )

    try:
        data = json.loads(proc.stdout) if proc.stdout.strip() else {}
    except json.JSONDecodeError as exc:
        return ScannerExecutionResult(
            scanner="semgrep",
            status=ScannerStatus.FAILED,
            duration_ms=duration_ms,
            retry_count=retries,
            exit_code=proc.returncode,
            error_message=f"Invalid Semgrep JSON output: {exc}",
            failure_class=FailureClass.TOOL_FAILURE,
        )

    findings = parse_semgrep_output(data, workspace)
    log_event(logger, 20, "Semgrep scan finished", findings_count=len(findings), duration_ms=duration_ms)
    return ScannerExecutionResult(
        scanner="semgrep",
        status=ScannerStatus.SUCCESS,
        duration_ms=duration_ms,
        retry_count=retries,
        exit_code=proc.returncode,
        findings_count=len(findings),
        findings=findings,
    )


# ------------------------------------------------------------------------------
# Gitleaks
# ------------------------------------------------------------------------------


def parse_gitleaks_output(raw_items: list[dict[str, Any]], workspace: Path) -> list[NormalizedFinding]:
    findings: list[NormalizedFinding] = []
    for item in raw_items:
        rule_id = str(item.get("RuleID", "secret-detected"))
        file_path = _relative_posix(str(item.get("File", "")), workspace)
        start_line = item.get("StartLine")
        end_line = item.get("EndLine")
        desc = str(item.get("Description", "Potential hardcoded secret detected."))
        # Never persist unmasked secrets; gitleaks --redact masks Secret, and we redact again.
        match_preview = redact_secrets(str(item.get("Secret", "") or item.get("Match", "")))
        if len(match_preview) > 24 and "REDACTED" not in match_preview:
            match_preview = f"{match_preview[:4]}***REDACTED***"
        fp = compute_fingerprint("secret", rule_id, file_path, str(start_line or ""))
        findings.append(
            NormalizedFinding(
                finding_id=make_finding_id("gitleaks", fp),
                fingerprint=fp,
                title=f"Hardcoded secret ({rule_id})",
                description=f"{desc} Redacted preview: {match_preview or '***REDACTED***'}",
                category=FindingCategory.SECRET,
                severity=Severity.HIGH,
                source=FindingSource.GITLEAKS,
                rule_id=rule_id,
                file_path=file_path,
                start_line=start_line,
                end_line=end_line,
                cwe_ids=["CWE-798"],
                remediation="Remove the secret from source control, rotate/revoke it immediately, and load credentials from environment variables or a secret manager.",
                evidence={"rule_id": rule_id, "entropy": item.get("Entropy"), "fingerprint": item.get("Fingerprint", "")},
                scanner_sources=[FindingSource.GITLEAKS.value],
            )
        )
    return findings


def run_gitleaks(workspace_path: str | Path, settings: Settings | None = None) -> ScannerExecutionResult:
    cfg = settings or get_settings()
    workspace = validate_workspace_path(workspace_path, cfg)

    temp_dir = Path(tempfile.mkdtemp(prefix="reposhield_gitleaks_"))
    report_path = temp_dir / "report.json"

    try:
        if cfg.scanner_runner_mode == "docker":
            if not shutil.which("docker"):
                return ScannerExecutionResult(
                    scanner="gitleaks",
                    status=ScannerStatus.UNAVAILABLE,
                    error_message="Docker executable not found for docker scanner mode.",
                    failure_class=FailureClass.TOOL_FAILURE,
                )
            cmd = _build_docker_cmd(
                "gitleaks",
                workspace,
                [
                    "detect",
                    "--source",
                    "/target",
                    "--no-git",
                    "--redact",
                    "--report-format",
                    "json",
                    "--report-path",
                    "/out/report.json",
                    "--exit-code",
                    "1",
                ],
                cfg,
                extra_volumes=[(temp_dir, "/out", "rw")],
            )
            use_stdout = False
        else:
            binary = locate_scanner_binary("gitleaks", cfg)
            if not binary:
                return ScannerExecutionResult(
                    scanner="gitleaks",
                    status=ScannerStatus.UNAVAILABLE,
                    error_message="gitleaks binary not found on PATH or WinGet directories.",
                    failure_class=FailureClass.TOOL_FAILURE,
                )
            cmd = [
                binary,
                "detect",
                "--source",
                str(workspace),
                "--no-git",
                "--redact",
                "--report-format",
                "json",
                "--report-path",
                str(report_path),
                "--exit-code",
                "1",
            ]
            use_stdout = False

        proc, duration_ms, retries, err, timed_out = _run_subprocess(
            cmd, timeout=cfg.scanner_timeout_seconds, max_retries=cfg.scanner_max_retries
        )
        if timed_out:
            return ScannerExecutionResult(
                scanner="gitleaks",
                status=ScannerStatus.TIMEOUT,
                duration_ms=duration_ms,
                retry_count=retries,
                error_message=err,
                failure_class=FailureClass.TOOL_FAILURE,
            )
        if proc is None:
            return ScannerExecutionResult(
                scanner="gitleaks",
                status=ScannerStatus.FAILED,
                duration_ms=duration_ms,
                retry_count=retries,
                error_message=err,
                failure_class=FailureClass.TOOL_FAILURE,
            )

        # gitleaks returns 0 (no leaks) or 1 (leaks found).
        if proc.returncode not in (0, 1):
            return ScannerExecutionResult(
                scanner="gitleaks",
                status=ScannerStatus.FAILED,
                duration_ms=duration_ms,
                retry_count=retries,
                exit_code=proc.returncode,
                error_message=redact_secrets((proc.stderr or proc.stdout or "")[:500]),
                failure_class=FailureClass.TOOL_FAILURE,
            )

        raw_text = proc.stdout if use_stdout else (report_path.read_text(encoding="utf-8", errors="ignore") if report_path.exists() else "")
        raw_text = raw_text.strip()
        if not raw_text:
            items: list[dict[str, Any]] = []
        else:
            parsed = json.loads(raw_text)
            items = parsed if isinstance(parsed, list) else []

        findings = parse_gitleaks_output(items, workspace)
        log_event(logger, 20, "Gitleaks scan finished", findings_count=len(findings), duration_ms=duration_ms)
        return ScannerExecutionResult(
            scanner="gitleaks",
            status=ScannerStatus.SUCCESS,
            duration_ms=duration_ms,
            retry_count=retries,
            exit_code=proc.returncode,
            findings_count=len(findings),
            findings=findings,
        )
    except json.JSONDecodeError as exc:
        return ScannerExecutionResult(
            scanner="gitleaks",
            status=ScannerStatus.FAILED,
            error_message=f"Invalid Gitleaks JSON output: {exc}",
            failure_class=FailureClass.TOOL_FAILURE,
        )
    finally:
        shutil.rmtree(temp_dir, ignore_errors=True)


# ------------------------------------------------------------------------------
# OSV-Scanner
# ------------------------------------------------------------------------------


def parse_osv_output(
    raw_json: dict[str, Any],
    workspace: Path,
    direct_deps: set[tuple[str, str]] | None = None,
) -> list[NormalizedFinding]:
    direct = direct_deps or set()
    findings: list[NormalizedFinding] = []
    for result in raw_json.get("results") or []:
        source_path = _relative_posix(str((result.get("source") or {}).get("path", "")), workspace)
        for pkg_entry in result.get("packages") or []:
            pkg = pkg_entry.get("package") or {}
            pkg_name = str(pkg.get("name", "unknown"))
            pkg_ver = str(pkg.get("version", "unknown"))
            ecosystem = str(pkg.get("ecosystem", "unknown"))
            norm_pkg = _normalize_pypi_name(pkg_name) if ecosystem.lower() == "pypi" else pkg_name.lower()
            dep_type = "direct" if (ecosystem.lower(), norm_pkg) in direct else ("transitive" if direct else "unknown")

            for vuln in pkg_entry.get("vulnerabilities") or []:
                vuln_id = str(vuln.get("id", ""))
                aliases = [str(a) for a in (vuln.get("aliases") or [])]
                all_ids = [vuln_id, *aliases]
                cve_ids = sorted({i for i in all_ids if i.upper().startswith("CVE-")})
                ghsa_ids = sorted({i for i in all_ids if i.upper().startswith("GHSA-")})
                summary = str(vuln.get("summary") or vuln.get("details") or f"Vulnerability {vuln_id} in {pkg_name}")
                severity = _extract_osv_severity(vuln)
                fixed_version = _extract_fixed_from_osv_vuln(vuln, pkg_name)
                refs = [str(r.get("url")) for r in (vuln.get("references") or []) if r.get("url")][:5]
                primary_id = cve_ids[0] if cve_ids else (ghsa_ids[0] if ghsa_ids else vuln_id)

                fp = compute_fingerprint("dependency", ecosystem, norm_pkg, pkg_ver, primary_id)
                remediation = (
                    f"Upgrade {pkg_name} from {pkg_ver} to {fixed_version} or later."
                    if fixed_version
                    else f"Review advisory {primary_id} for {pkg_name}=={pkg_ver} and apply vendor guidance or migrate."
                )
                findings.append(
                    NormalizedFinding(
                        finding_id=make_finding_id("osv", fp),
                        fingerprint=fp,
                        title=f"{pkg_name} {pkg_ver} ({primary_id})",
                        description=summary[:800],
                        category=FindingCategory.DEPENDENCY,
                        severity=severity,
                        source=FindingSource.OSV_SCANNER,
                        rule_id=vuln_id,
                        file_path=source_path,
                        cve_ids=cve_ids,
                        ghsa_ids=ghsa_ids,
                        cwe_ids=_extract_cwe_ids(vuln.get("database_specific")),
                        dependency=DependencyInfo(
                            package_name=pkg_name,
                            installed_version=pkg_ver,
                            vulnerable_version_range=_extract_vuln_range(vuln),
                            fixed_version=fixed_version,
                            ecosystem=ecosystem,
                            dependency_type=dep_type,
                            cve_ids=cve_ids,
                            ghsa_ids=ghsa_ids,
                            references=refs,
                        ),
                        remediation=remediation,
                        evidence={"osv_id": vuln_id, "aliases": aliases, "manifest": source_path},
                        scanner_sources=[FindingSource.OSV_SCANNER.value],
                    )
                )
    return findings


def _extract_osv_severity(vuln: dict[str, Any]) -> Severity:
    db_spec = vuln.get("database_specific") or {}
    if db_spec.get("severity"):
        return _map_severity(str(db_spec["severity"]))
    for sev in vuln.get("severity") or []:
        score_str = str(sev.get("score", ""))
        if re.match(r"^\d+(\.\d+)?$", score_str):
            score = float(score_str)
            if score >= 9.0:
                return Severity.CRITICAL
            if score >= 7.0:
                return Severity.HIGH
            if score >= 4.0:
                return Severity.MEDIUM
            return Severity.LOW
    return Severity.MEDIUM


def _extract_fixed_from_osv_vuln(vuln: dict[str, Any], pkg_name: str) -> str:
    for aff in vuln.get("affected") or []:
        name = str((aff.get("package") or {}).get("name", ""))
        if name and name.lower() != pkg_name.lower():
            continue
        for rng in aff.get("ranges") or []:
            for ev in rng.get("events") or []:
                if ev.get("fixed"):
                    return str(ev["fixed"])
    return ""


def _extract_vuln_range(vuln: dict[str, Any]) -> str:
    for aff in vuln.get("affected") or []:
        for rng in aff.get("ranges") or []:
            events = rng.get("events") or []
            intro = next((str(e["introduced"]) for e in events if "introduced" in e), "")
            fixed = next((str(e["fixed"]) for e in events if "fixed" in e), "")
            if intro or fixed:
                if fixed:
                    return f">={intro or '0'}, <{fixed}"
                return f">={intro}"
    return ""


def run_osv_scanner(workspace_path: str | Path, settings: Settings | None = None) -> ScannerExecutionResult:
    cfg = settings or get_settings()
    workspace = validate_workspace_path(workspace_path, cfg)
    direct_deps = parse_direct_dependencies(workspace)

    if cfg.scanner_runner_mode == "docker":
        if not shutil.which("docker"):
            return ScannerExecutionResult(
                scanner="osv-scanner",
                status=ScannerStatus.UNAVAILABLE,
                error_message="Docker executable not found for docker scanner mode.",
                failure_class=FailureClass.TOOL_FAILURE,
            )
        osv_cache = cfg.scanner_cache_dir / "osv"
        osv_cache.mkdir(parents=True, exist_ok=True)
        # Prefer native Linux Docker named volume (much faster than Windows NTFS bind mount for 215MB npm/all.zip).
        osv_volume_name = "reposhield_osv_cache"
        use_osv_volume = _docker_volume_exists(osv_volume_name)
        has_osv_db = use_osv_volume or any(osv_cache.rglob("*.zip"))
        if cfg.osv_docker_offline and has_osv_db:
            osv_source: Path | str = osv_volume_name if use_osv_volume else osv_cache
            cmd = _build_docker_cmd(
                "osv-scanner",
                workspace,
                [
                    "scan",
                    "source",
                    "-r",
                    "--offline",
                    "--offline-vulnerabilities",
                    "--verbosity",
                    "error",
                    "--format",
                    "json",
                    "/target",
                ],
                cfg,
                extra_volumes=[(osv_source, "/cache/osv", "ro")],
                extra_env={"OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY": "/cache/osv"},
                network_mode=cfg.docker_network_mode,
            )
        elif cfg.osv_docker_offline and not has_osv_db:
            return ScannerExecutionResult(
                scanner="osv-scanner",
                status=ScannerStatus.UNAVAILABLE,
                error_message=(
                    "OSV offline DB cache is empty. Run `python scripts/refresh_scanner_dbs.py` "
                    "to pre-warm databases for --network=none scans."
                ),
                failure_class=FailureClass.TOOL_FAILURE,
            )
        else:
            cmd = _build_docker_cmd(
                "osv-scanner",
                workspace,
                ["scan", "source", "-r", "--verbosity", "error", "--format", "json", "/target"],
                cfg,
            )
    else:
        binary = locate_scanner_binary("osv-scanner", cfg)
        if not binary:
            return ScannerExecutionResult(
                scanner="osv-scanner",
                status=ScannerStatus.UNAVAILABLE,
                error_message="osv-scanner binary not found on PATH or WinGet directories.",
                failure_class=FailureClass.TOOL_FAILURE,
            )
        cmd = [binary, "scan", "source", "-r", "--format", "json", str(workspace)]

    proc, duration_ms, retries, err, timed_out = _run_subprocess(
        cmd, timeout=max(cfg.scanner_timeout_seconds, 180), max_retries=cfg.scanner_max_retries
    )
    if timed_out:
        return ScannerExecutionResult(
            scanner="osv-scanner",
            status=ScannerStatus.TIMEOUT,
            duration_ms=duration_ms,
            retry_count=retries,
            error_message=err,
            failure_class=FailureClass.TOOL_FAILURE,
        )
    if proc is None:
        return ScannerExecutionResult(
            scanner="osv-scanner",
            status=ScannerStatus.FAILED,
            duration_ms=duration_ms,
            retry_count=retries,
            error_message=err,
            failure_class=FailureClass.TOOL_FAILURE,
        )

    # osv-scanner exit codes: 0 (clean), 1 (vulns found), 128 (no supported packages found).
    if proc.returncode == 128:
        return ScannerExecutionResult(
            scanner="osv-scanner",
            status=ScannerStatus.SUCCESS,
            duration_ms=duration_ms,
            retry_count=retries,
            exit_code=proc.returncode,
            findings_count=0,
            warnings=["No supported dependency lockfiles or manifests detected by osv-scanner."],
        )
    if proc.returncode not in (0, 1):
        return ScannerExecutionResult(
            scanner="osv-scanner",
            status=ScannerStatus.FAILED,
            duration_ms=duration_ms,
            retry_count=retries,
            exit_code=proc.returncode,
            error_message=redact_secrets((proc.stderr or proc.stdout or "")[:500]),
            failure_class=FailureClass.TOOL_FAILURE,
        )

    try:
        data = json.loads(proc.stdout) if proc.stdout.strip() else {}
    except json.JSONDecodeError as exc:
        return ScannerExecutionResult(
            scanner="osv-scanner",
            status=ScannerStatus.FAILED,
            duration_ms=duration_ms,
            retry_count=retries,
            exit_code=proc.returncode,
            error_message=f"Invalid OSV-Scanner JSON output: {exc}",
            failure_class=FailureClass.TOOL_FAILURE,
        )

    findings = parse_osv_output(data, workspace, direct_deps=direct_deps)
    log_event(logger, 20, "OSV-Scanner scan finished", findings_count=len(findings), duration_ms=duration_ms)
    return ScannerExecutionResult(
        scanner="osv-scanner",
        status=ScannerStatus.SUCCESS,
        duration_ms=duration_ms,
        retry_count=retries,
        exit_code=proc.returncode,
        findings_count=len(findings),
        findings=findings,
    )


# ------------------------------------------------------------------------------
# Trivy
# ------------------------------------------------------------------------------


def parse_trivy_output(
    raw_json: dict[str, Any],
    workspace: Path,
    direct_deps: set[tuple[str, str]] | None = None,
) -> list[NormalizedFinding]:
    direct = direct_deps or set()
    findings: list[NormalizedFinding] = []
    for result in raw_json.get("Results") or []:
        target = _relative_posix(str(result.get("Target", "")), workspace)
        ecosystem = _trivy_type_to_ecosystem(str(result.get("Type", "")))

        for vuln in result.get("Vulnerabilities") or []:
            pkg_name = str(vuln.get("PkgName", "unknown"))
            pkg_ver = str(vuln.get("InstalledVersion", "unknown"))
            fixed = str(vuln.get("FixedVersion", "") or "")
            vuln_id = str(vuln.get("VulnerabilityID", ""))
            cve_ids = [vuln_id] if vuln_id.upper().startswith("CVE-") else []
            ghsa_ids = [vuln_id] if vuln_id.upper().startswith("GHSA-") else []
            norm_pkg = _normalize_pypi_name(pkg_name) if ecosystem.lower() == "pypi" else pkg_name.lower()
            dep_type = "direct" if (ecosystem.lower(), norm_pkg) in direct else ("transitive" if direct else "unknown")
            fp = compute_fingerprint("dependency", ecosystem, norm_pkg, pkg_ver, vuln_id)
            remediation = (
                f"Upgrade {pkg_name} from {pkg_ver} to {fixed}."
                if fixed
                else f"Check vendor advisory for {vuln_id} affecting {pkg_name}=={pkg_ver}."
            )
            findings.append(
                NormalizedFinding(
                    finding_id=make_finding_id("trivy", fp),
                    fingerprint=fp,
                    title=f"{pkg_name} {pkg_ver} ({vuln_id})",
                    description=str(vuln.get("Title") or vuln.get("Description") or vuln_id)[:800],
                    category=FindingCategory.DEPENDENCY,
                    severity=_map_severity(vuln.get("Severity")),
                    source=FindingSource.TRIVY,
                    rule_id=vuln_id,
                    file_path=target,
                    cve_ids=cve_ids,
                    ghsa_ids=ghsa_ids,
                    cwe_ids=[str(c).upper() for c in (vuln.get("CweIDs") or [])],
                    dependency=DependencyInfo(
                        package_name=pkg_name,
                        installed_version=pkg_ver,
                        fixed_version=fixed,
                        ecosystem=ecosystem,
                        dependency_type=dep_type,
                        cve_ids=cve_ids,
                        ghsa_ids=ghsa_ids,
                        references=[str(u) for u in (vuln.get("References") or [])][:5],
                    ),
                    remediation=remediation,
                    evidence={"vuln_id": vuln_id, "target": target, "data_source": (vuln.get("DataSource") or {}).get("Name", "")},
                    scanner_sources=[FindingSource.TRIVY.value],
                )
            )

        for misconf in result.get("Misconfigurations") or []:
            mc_id = str(misconf.get("ID", "misconfig"))
            start_line = ((misconf.get("CauseMetadata") or {}).get("StartLine"))
            fp = compute_fingerprint("misconfiguration", mc_id, target, str(start_line or ""))
            findings.append(
                NormalizedFinding(
                    finding_id=make_finding_id("trivy", fp),
                    fingerprint=fp,
                    title=f"Misconfiguration: {misconf.get('Title', mc_id)}",
                    description=str(misconf.get("Description", ""))[:800],
                    category=FindingCategory.MISCONFIGURATION,
                    severity=_map_severity(misconf.get("Severity")),
                    source=FindingSource.TRIVY,
                    rule_id=mc_id,
                    file_path=target,
                    start_line=start_line,
                    remediation=str(misconf.get("Resolution", "")),
                    evidence={"id": mc_id, "primary_url": misconf.get("PrimaryURL", "")},
                    scanner_sources=[FindingSource.TRIVY.value],
                )
            )

        for sec in result.get("Secrets") or []:
            rule_id = str(sec.get("RuleID", "secret"))
            start_line = sec.get("StartLine")
            fp = compute_fingerprint("secret", rule_id, target, str(start_line or ""))
            findings.append(
                NormalizedFinding(
                    finding_id=make_finding_id("trivy", fp),
                    fingerprint=fp,
                    title=f"Hardcoded secret ({rule_id})",
                    description=f"Trivy detected a secret matching rule '{rule_id}'. Value redacted.",
                    category=FindingCategory.SECRET,
                    severity=_map_severity(sec.get("Severity") or "HIGH"),
                    source=FindingSource.TRIVY,
                    rule_id=rule_id,
                    file_path=target,
                    start_line=start_line,
                    cwe_ids=["CWE-798"],
                    remediation="Remove secret from repository, rotate immediately, and use environment variables or a secret manager.",
                    evidence={"rule_id": rule_id, "category": sec.get("Category", "")},
                    scanner_sources=[FindingSource.TRIVY.value],
                )
            )
    return findings


def _trivy_type_to_ecosystem(trivy_type: str) -> str:
    mapping = {
        "pip": "PyPI",
        "pipenv": "PyPI",
        "poetry": "PyPI",
        "uv": "PyPI",
        "npm": "npm",
        "yarn": "npm",
        "pnpm": "npm",
        "gomod": "Go",
        "cargo": "crates.io",
        "bundler": "RubyGems",
        "composer": "Packagist",
        "jar": "Maven",
        "pom": "Maven",
    }
    return mapping.get(trivy_type.lower(), trivy_type or "unknown")


def run_trivy(workspace_path: str | Path, settings: Settings | None = None) -> ScannerExecutionResult:
    cfg = settings or get_settings()
    workspace = validate_workspace_path(workspace_path, cfg)
    direct_deps = parse_direct_dependencies(workspace)

    if cfg.scanner_runner_mode == "docker":
        if not shutil.which("docker"):
            return ScannerExecutionResult(
                scanner="trivy",
                status=ScannerStatus.UNAVAILABLE,
                error_message="Docker executable not found for docker scanner mode.",
                failure_class=FailureClass.TOOL_FAILURE,
            )
        trivy_cache = cfg.scanner_cache_dir / "trivy"
        trivy_cache.mkdir(parents=True, exist_ok=True)
        trivy_volume_name = "reposhield_trivy_cache"
        use_trivy_volume = _docker_volume_exists(trivy_volume_name)
        has_db = use_trivy_volume or any(trivy_cache.rglob("trivy.db"))
        trivy_args = [
            "fs",
            "--cache-dir",
            "/cache/trivy",
            "--scanners",
            "vuln,misconfig,secret",
            "--format",
            "json",
            "--quiet",
            "--offline-scan",
        ]
        if has_db:
            trivy_args.extend(["--skip-db-update", "--skip-java-db-update"])
            trivy_net = cfg.docker_network_mode
            trivy_cache_mode = "ro"
        elif cfg.docker_network_mode == "none":
            return ScannerExecutionResult(
                scanner="trivy",
                status=ScannerStatus.UNAVAILABLE,
                error_message=(
                    "Trivy offline DB cache is empty. Run `python scripts/refresh_scanner_dbs.py` "
                    "to pre-warm databases for --network=none scans."
                ),
                failure_class=FailureClass.TOOL_FAILURE,
            )
        else:
            trivy_net = cfg.docker_network_mode
            trivy_cache_mode = "rw"
        trivy_args.append("/target")
        trivy_source: Path | str = trivy_volume_name if use_trivy_volume else trivy_cache
        cmd = _build_docker_cmd(
            "trivy",
            workspace,
            trivy_args,
            cfg,
            extra_volumes=[(trivy_source, "/cache/trivy", trivy_cache_mode)],
            extra_env={"TRIVY_CACHE_DIR": "/cache/trivy", "TRIVY_NO_PROGRESS": "true"},
            network_mode=trivy_net,
        )
    else:
        binary = locate_scanner_binary("trivy", cfg)
        if not binary:
            return ScannerExecutionResult(
                scanner="trivy",
                status=ScannerStatus.UNAVAILABLE,
                error_message="trivy binary not found on PATH or WinGet directories.",
                failure_class=FailureClass.TOOL_FAILURE,
            )
        cmd = [
            binary,
            "fs",
            "--scanners",
            "vuln,misconfig,secret",
            "--format",
            "json",
            "--quiet",
            str(workspace),
        ]

    proc, duration_ms, retries, err, timed_out = _run_subprocess(
        cmd, timeout=max(cfg.scanner_timeout_seconds, 180), max_retries=cfg.scanner_max_retries
    )
    if timed_out:
        return ScannerExecutionResult(
            scanner="trivy",
            status=ScannerStatus.TIMEOUT,
            duration_ms=duration_ms,
            retry_count=retries,
            error_message=err,
            failure_class=FailureClass.TOOL_FAILURE,
        )
    if proc is None:
        return ScannerExecutionResult(
            scanner="trivy",
            status=ScannerStatus.FAILED,
            duration_ms=duration_ms,
            retry_count=retries,
            error_message=err,
            failure_class=FailureClass.TOOL_FAILURE,
        )

    if proc.returncode != 0:
        return ScannerExecutionResult(
            scanner="trivy",
            status=ScannerStatus.FAILED,
            duration_ms=duration_ms,
            retry_count=retries,
            exit_code=proc.returncode,
            error_message=redact_secrets((proc.stderr or proc.stdout or "")[:500]),
            failure_class=FailureClass.TOOL_FAILURE,
        )

    try:
        data = json.loads(proc.stdout) if proc.stdout.strip() else {}
    except json.JSONDecodeError as exc:
        return ScannerExecutionResult(
            scanner="trivy",
            status=ScannerStatus.FAILED,
            duration_ms=duration_ms,
            retry_count=retries,
            exit_code=proc.returncode,
            error_message=f"Invalid Trivy JSON output: {exc}",
            failure_class=FailureClass.TOOL_FAILURE,
        )

    findings = parse_trivy_output(data, workspace, direct_deps=direct_deps)
    log_event(logger, 20, "Trivy scan finished", findings_count=len(findings), duration_ms=duration_ms)
    return ScannerExecutionResult(
        scanner="trivy",
        status=ScannerStatus.SUCCESS,
        duration_ms=duration_ms,
        retry_count=retries,
        exit_code=proc.returncode,
        findings_count=len(findings),
        findings=findings,
    )


# ------------------------------------------------------------------------------
# Syft (SBOM)
# ------------------------------------------------------------------------------


def parse_cyclonedx_sbom(raw_json: dict[str, Any], direct_deps: set[tuple[str, str]] | None = None) -> SBOMSummary:
    direct = direct_deps or set()
    packages: list[SBOMPackage] = []
    eco_counts: dict[str, int] = {}

    for comp in raw_json.get("components") or []:
        name = str(comp.get("name", "unknown"))
        version = str(comp.get("version", "unknown") or "unknown")
        purl = str(comp.get("purl", "") or "")
        ecosystem = _purl_to_ecosystem(purl)
        norm_pkg = _normalize_pypi_name(name) if ecosystem.lower() == "pypi" else name.lower()
        is_direct: bool | None = None
        if direct:
            is_direct = (ecosystem.lower(), norm_pkg) in direct

        licenses = []
        for lic in comp.get("licenses") or []:
            expr = lic.get("expression") or (lic.get("license") or {}).get("id") or (lic.get("license") or {}).get("name")
            if expr:
                licenses.append(str(expr))

        locations = [
            str(prop.get("value", ""))
            for prop in (comp.get("properties") or [])
            if "location" in str(prop.get("name", "")).lower() and prop.get("value")
        ][:5]

        eco_counts[ecosystem] = eco_counts.get(ecosystem, 0) + 1
        packages.append(
            SBOMPackage(
                name=name,
                version=version,
                ecosystem=ecosystem,
                purl=purl,
                license=", ".join(licenses),
                package_type=str(comp.get("type", "library")),
                direct=is_direct,
                locations=locations,
            )
        )

    return SBOMSummary(
        format="cyclonedx-json",
        tool="syft",
        total_packages=len(packages),
        ecosystems=eco_counts,
        packages=packages,
        generated=True,
        message=f"Generated CycloneDX SBOM with {len(packages)} component(s).",
    )


def _purl_to_ecosystem(purl: str) -> str:
    if not purl.startswith("pkg:"):
        return "unknown"
    body = purl[4:].split("/", 1)[0].lower()
    mapping = {
        "pypi": "PyPI",
        "npm": "npm",
        "golang": "Go",
        "maven": "Maven",
        "cargo": "crates.io",
        "gem": "RubyGems",
        "composer": "Packagist",
    }
    return mapping.get(body, body)


def generate_sbom(
    workspace_path: str | Path,
    *,
    output_path: Path | None = None,
    settings: Settings | None = None,
) -> tuple[SBOMSummary, ScannerExecutionResult]:
    cfg = settings or get_settings()
    workspace = validate_workspace_path(workspace_path, cfg)
    direct_deps = parse_direct_dependencies(workspace)

    if cfg.scanner_runner_mode == "docker":
        if not shutil.which("docker"):
            summary = SBOMSummary(generated=False, message="Docker not available for Syft SBOM generation.")
            return summary, ScannerExecutionResult(
                scanner="syft",
                status=ScannerStatus.UNAVAILABLE,
                error_message=summary.message,
                failure_class=FailureClass.TOOL_FAILURE,
            )
        cmd = _build_docker_cmd(
            "syft",
            workspace,
            ["dir:/target", "-o", "cyclonedx-json", "-q"],
            cfg,
            extra_env={"SYFT_CHECK_FOR_APP_UPDATE": "false", "XDG_CACHE_HOME": "/tmp/.cache"},
        )
    else:
        binary = locate_scanner_binary("syft", cfg)
        if not binary:
            summary = SBOMSummary(generated=False, message="syft binary not found on PATH or WinGet directories.")
            return summary, ScannerExecutionResult(
                scanner="syft",
                status=ScannerStatus.UNAVAILABLE,
                error_message=summary.message,
                failure_class=FailureClass.TOOL_FAILURE,
            )
        cmd = [binary, f"dir:{workspace}", "-o", "cyclonedx-json", "-q"]

    proc, duration_ms, retries, err, timed_out = _run_subprocess(
        cmd, timeout=max(cfg.scanner_timeout_seconds, 180), max_retries=cfg.scanner_max_retries
    )
    if timed_out or proc is None or proc.returncode != 0:
        msg = err or redact_secrets(((proc.stderr or proc.stdout) if proc else "")[:500]) or "Syft failed"
        summary = SBOMSummary(generated=False, message=msg)
        return summary, ScannerExecutionResult(
            scanner="syft",
            status=ScannerStatus.TIMEOUT if timed_out else ScannerStatus.FAILED,
            duration_ms=duration_ms,
            retry_count=retries,
            exit_code=proc.returncode if proc else None,
            error_message=msg,
            failure_class=FailureClass.TOOL_FAILURE,
        )

    try:
        data = json.loads(proc.stdout) if proc.stdout.strip() else {}
    except json.JSONDecodeError as exc:
        msg = f"Invalid Syft CycloneDX JSON: {exc}"
        return SBOMSummary(generated=False, message=msg), ScannerExecutionResult(
            scanner="syft",
            status=ScannerStatus.FAILED,
            duration_ms=duration_ms,
            retry_count=retries,
            error_message=msg,
            failure_class=FailureClass.TOOL_FAILURE,
        )

    summary = parse_cyclonedx_sbom(data, direct_deps=direct_deps)
    if output_path is not None:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(json.dumps(data, indent=2), encoding="utf-8")
        summary.sbom_path = str(output_path)

    log_event(logger, 20, "Syft SBOM generated", total_packages=summary.total_packages, duration_ms=duration_ms)
    return summary, ScannerExecutionResult(
        scanner="syft",
        status=ScannerStatus.SUCCESS,
        duration_ms=duration_ms,
        retry_count=retries,
        exit_code=proc.returncode,
        metadata={"total_packages": summary.total_packages, "ecosystems": summary.ecosystems},
    )
