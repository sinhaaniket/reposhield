"""Security guardrails: SSRF-safe URL validation, path containment, safe subprocess env, and git clone."""

from __future__ import annotations

import ipaddress
import os
import re
import shutil
import socket
import stat
import subprocess
import uuid
from pathlib import Path
from urllib.parse import urlparse

from app.config.settings import Settings, get_settings

# Strict owner/repo regex matching GitHub naming rules (no traversal or query tricks).
_GITHUB_SEGMENT_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,98}[A-Za-z0-9])?$")

# Only pass benign OS variables into git and scanner subprocesses — never secrets!
_ALLOWED_ENV_KEYS = (
    "PATH",
    "SYSTEMROOT",
    "WINDIR",
    "COMSPEC",
    "TEMP",
    "TMP",
    "USERPROFILE",
    "HOME",
    "LOCALAPPDATA",
    "APPDATA",
    "PATHEXT",
    "LANG",
    "LC_ALL",
)


class SecurityValidationError(ValueError):
    """Raised when an untrusted input violates a security guardrail."""


def validate_github_url(
    raw_url: str,
    *,
    resolve_dns: bool = True,
) -> tuple[str, str, str]:
    """Validate and normalize a public GitHub HTTPS URL against SSRF and traversal.

    Returns ``(normalized_url, owner, repo)``.
    """
    if not isinstance(raw_url, str) or not raw_url.strip():
        raise SecurityValidationError("Repository URL must be a non-empty string.")

    url = raw_url.strip()
    if any(ch in url for ch in ("\x00", "\n", "\r", " ", "\\")):
        raise SecurityValidationError("Repository URL contains forbidden characters.")

    parsed = urlparse(url)
    if parsed.scheme.lower() != "https":
        raise SecurityValidationError("Only HTTPS GitHub repository URLs are allowed.")
    if parsed.username or parsed.password:
        raise SecurityValidationError("Credentials in repository URL are not allowed.")
    if parsed.port is not None and parsed.port != 443:
        raise SecurityValidationError("Non-standard ports are not allowed.")
    if parsed.query or parsed.fragment:
        raise SecurityValidationError("Query parameters and fragments are not allowed in repository URL.")

    hostname = (parsed.hostname or "").lower()
    if hostname != "github.com":
        raise SecurityValidationError(f"Only github.com URLs are allowed (got '{hostname}').")

    parts = [p for p in parsed.path.split("/") if p]
    if len(parts) != 2:
        raise SecurityValidationError("Repository URL must have the form https://github.com/<owner>/<repo>.")

    owner, repo = parts[0], parts[1]
    if repo.endswith(".git"):
        repo = repo[:-4]

    if owner in (".", "..") or repo in (".", ".."):
        raise SecurityValidationError("Path traversal segments are not allowed.")
    if not _GITHUB_SEGMENT_RE.match(owner) or not _GITHUB_SEGMENT_RE.match(repo):
        raise SecurityValidationError("Invalid GitHub owner or repository name.")

    if resolve_dns:
        _assert_public_host(hostname)

    normalized = f"https://github.com/{owner}/{repo}"
    return normalized, owner, repo


def _assert_public_host(hostname: str) -> None:
    """Reject hosts that resolve to private, loopback, link-local, or reserved IPs."""
    try:
        infos = socket.getaddrinfo(hostname, 443, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise SecurityValidationError(f"Could not resolve host '{hostname}': {exc}") from exc

    if not infos:
        raise SecurityValidationError(f"Host '{hostname}' did not resolve to any IP address.")

    for info in infos:
        ip_str = info[4][0]
        ip_obj = ipaddress.ip_address(ip_str)
        if (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_multicast
            or ip_obj.is_reserved
            or ip_obj.is_unspecified
        ):
            raise SecurityValidationError(f"Host '{hostname}' resolved to disallowed IP address {ip_str}.")


def validate_workspace_path(workspace_path: str | Path, settings: Settings | None = None) -> Path:
    """Ensure ``workspace_path`` exists and is strictly inside an allowed root."""
    cfg = settings or get_settings()
    if not workspace_path:
        raise SecurityValidationError("Workspace path must not be empty.")

    candidate = Path(workspace_path).resolve()
    allowed_roots = [cfg.workspace_root.resolve()]
    if cfg.allow_local_fixture_paths:
        golden_root = (Path(__file__).resolve().parents[3] / "datasets" / "golden").resolve()
        allowed_roots.append(golden_root)

    if not any(candidate == root or candidate.is_relative_to(root) for root in allowed_roots):
        raise SecurityValidationError("Access denied: path escapes allowed workspace root.")
    if not candidate.exists() or not candidate.is_dir():
        raise SecurityValidationError(f"Workspace directory does not exist: {candidate.name}")
    return candidate


def safe_join(root: Path, relative_path: str) -> Path:
    """Safely join a relative path inside ``root`` preventing path traversal."""
    root_resolved = root.resolve()
    target = (root_resolved / relative_path).resolve()
    if not (target == root_resolved or target.is_relative_to(root_resolved)):
        raise SecurityValidationError(f"Path traversal blocked: {relative_path}")
    return target


def build_minimal_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    """Return a stripped environment containing only benign OS variables."""
    env = {k: os.environ[k] for k in _ALLOWED_ENV_KEYS if k in os.environ}
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    if extra:
        env.update(extra)
    return env


def get_directory_size_bytes(path: Path, max_bytes: int | None = None) -> int:
    """Compute total directory size in bytes, optionally short-circuiting above ``max_bytes``."""
    total = 0
    for root, dirs, files in os.walk(path, followlinks=False):
        dirs[:] = [d for d in dirs if not (Path(root) / d).is_symlink()]
        for fname in files:
            fpath = Path(root) / fname
            try:
                if fpath.is_symlink():
                    continue
                total += fpath.stat().st_size
                if max_bytes is not None and total > max_bytes:
                    return total
            except OSError:
                continue
    return total


def _handle_remove_readonly(func, path, _exc_info) -> None:
    try:
        os.chmod(path, stat.S_IWRITE)
        func(path)
    except OSError:
        pass


def cleanup_workspace(workspace_path: str | Path, settings: Settings | None = None) -> bool:
    """Safely delete a temporary cloned workspace inside ``workspace_root``."""
    cfg = settings or get_settings()
    if cfg.keep_workspaces:
        return False
    target = Path(workspace_path).resolve()
    root = cfg.workspace_root.resolve()
    # Never delete workspace_root itself or anything outside it.
    if target == root or not target.is_relative_to(root):
        return False
    if target.exists():
        shutil.rmtree(target, onerror=_handle_remove_readonly)
        return True
    return False


def clone_public_github_repo(
    repo_url: str,
    *,
    settings: Settings | None = None,
    resolve_dns: bool = True,
) -> tuple[Path, str, str, str]:
    """Shallow-clone a public GitHub repo into an isolated workspace directory.

    Returns ``(workspace_path, commit_sha, owner, repo)``.
    """
    cfg = settings or get_settings()
    normalized_url, owner, repo = validate_github_url(repo_url, resolve_dns=resolve_dns)
    cfg.workspace_root.mkdir(parents=True, exist_ok=True)

    workspace = (cfg.workspace_root / f"{owner}_{repo}_{uuid.uuid4().hex[:10]}").resolve()
    if not workspace.is_relative_to(cfg.workspace_root.resolve()):
        raise SecurityValidationError("Computed workspace path escapes workspace_root.")

    env = build_minimal_env({"GIT_ALLOW_PROTOCOL": "https"})
    cmd = [
        "git",
        "-c",
        "core.hooksPath=/dev/null",
        "-c",
        "core.symlinks=false",
        "-c",
        "protocol.file.allow=never",
        "clone",
        "--depth",
        "1",
        "--no-tags",
        "--single-branch",
        f"{normalized_url}.git",
        str(workspace),
    ]

    try:
        proc = subprocess.run(
            cmd,
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=cfg.clone_timeout_seconds,
            shell=False,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        if workspace.exists():
            shutil.rmtree(workspace, onerror=_handle_remove_readonly)
        raise TimeoutError(f"Repository clone timed out after {cfg.clone_timeout_seconds}s.") from exc
    except FileNotFoundError as exc:
        raise RuntimeError("git executable not found on PATH.") from exc

    if proc.returncode != 0:
        if workspace.exists():
            shutil.rmtree(workspace, onerror=_handle_remove_readonly)
        stderr = (proc.stderr or "").strip()[:500]
        raise RuntimeError(f"git clone failed (exit {proc.returncode}): {stderr}")

    max_bytes = cfg.max_repo_size_mb * 1024 * 1024
    size_bytes = get_directory_size_bytes(workspace, max_bytes=max_bytes + 1)
    if size_bytes > max_bytes:
        shutil.rmtree(workspace, onerror=_handle_remove_readonly)
        raise SecurityValidationError(
            f"Repository exceeds maximum allowed size of {cfg.max_repo_size_mb} MB."
        )

    commit_sha = ""
    try:
        rev = subprocess.run(
            ["git", "-C", str(workspace), "rev-parse", "HEAD"],
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=10,
            shell=False,
            check=False,
        )
        if rev.returncode == 0:
            commit_sha = rev.stdout.strip()
    except (subprocess.SubprocessError, OSError):
        commit_sha = ""

    return workspace, commit_sha, owner, repo
