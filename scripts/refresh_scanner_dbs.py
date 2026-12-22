"""Pre-warm offline vulnerability databases for isolated ``--network=none`` Docker scans.

Keeping database updates in this dedicated step ensures untrusted-repository
scanning containers can run with zero network egress.
"""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

from app.config.settings import get_settings  # noqa: E402


def _mount(path: Path) -> str:
    return str(path.resolve()).replace("\\", "/")


def _ensure_volume(name: str) -> None:
    subprocess.run(["docker", "volume", "create", name], stdin=subprocess.DEVNULL, shell=False, check=True, capture_output=True)


def refresh_trivy_db(cache_dir: Path) -> bool:
    """Download Trivy DB into native Linux Docker volume ``reposhield_trivy_cache`` (fast on WSL 2)."""
    _ensure_volume("reposhield_trivy_cache")
    cmd = [
        "docker",
        "run",
        "--rm",
        "--cpus=1.0",
        "--memory=1g",
        "-e",
        "TRIVY_CACHE_DIR=/cache/trivy",
        "-v",
        "reposhield_trivy_cache:/cache/trivy:rw",
        "aquasec/trivy:latest",
        "image",
        "--download-db-only",
        "--cache-dir",
        "/cache/trivy",
    ]
    print("Refreshing Trivy vulnerability DB into Docker volume 'reposhield_trivy_cache'...")
    proc = subprocess.run(cmd, stdin=subprocess.DEVNULL, shell=False, check=False)
    return proc.returncode == 0


def refresh_osv_db(cache_dir: Path) -> bool:
    """Download OSV offline vulnerability DBs into Docker volume ``reposhield_osv_cache``."""
    import tempfile

    _ensure_volume("reposhield_osv_cache")
    # Seed minimal manifests so OSV-Scanner downloads databases for common ecosystems (PyPI, npm, Go).
    with tempfile.TemporaryDirectory(prefix="reposhield_osv_seed_") as tmp:
        seed = Path(tmp)
        (seed / "requirements.txt").write_text("requests==2.31.0\n", encoding="utf-8")
        (seed / "package-lock.json").write_text(
            '{"name":"seed","lockfileVersion":3,"packages":{"":{"name":"seed"},"node_modules/lodash":{"version":"4.17.21"}}}\n',
            encoding="utf-8",
        )
        (seed / "go.mod").write_text("module seed\n\ngo 1.22\n\nrequire golang.org/x/text v0.14.0\n", encoding="utf-8")
        cmd = [
            "docker",
            "run",
            "--rm",
            "--cpus=1.0",
            "--memory=1g",
            "-e",
            "OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY=/cache/osv",
            "-v",
            "reposhield_osv_cache:/cache/osv:rw",
            "-v",
            f"{_mount(seed)}:/seed:ro",
            "ghcr.io/google/osv-scanner:latest",
            "scan",
            "source",
            "--download-offline-databases",
            "--offline-vulnerabilities",
            "/seed",
        ]
        print("Refreshing OSV-Scanner offline DB cache into Docker volume 'reposhield_osv_cache'...")
        proc = subprocess.run(cmd, stdin=subprocess.DEVNULL, shell=False, check=False)
        return proc.returncode in (0, 1)


def main() -> int:
    if not shutil.which("docker"):
        print("ERROR: docker executable not found on PATH.")
        return 1
    cfg = get_settings()
    cfg.ensure_runtime_dirs()

    trivy_ok = refresh_trivy_db(cfg.scanner_cache_dir)
    print(f"Trivy DB refresh: {'OK' if trivy_ok else 'FAILED'}")

    osv_ok = refresh_osv_db(cfg.scanner_cache_dir)
    print(f"OSV-Scanner DB refresh: {'OK' if osv_ok else 'FAILED (check image flags)'}")

    return 0 if trivy_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
