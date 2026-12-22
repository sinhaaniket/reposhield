"""Generate sample RepoShield audit reports (Markdown, JSON, HTML) from a real local fixture scan."""

from __future__ import annotations

import shutil
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

from app.config.settings import Settings  # noqa: E402
from app.database.repository import InMemoryAuditRepository  # noqa: E402
from app.graph.workflow import WorkflowDeps, execute_audit  # noqa: E402
from app.mcp.client import RepoShieldMCPClient  # noqa: E402


def main() -> int:
    sample_dir = ROOT / "reports" / "samples"
    sample_dir.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix="reposhield_sample_") as tmp:
        ws = Path(tmp) / "demo_vuln_app"
        ws.mkdir(parents=True)
        (ws / "requirements.txt").write_text("requests==2.19.1\nPyYAML==5.3.1\n", encoding="utf-8")
        (ws / "app.py").write_text(
            'import yaml\n\ndef load_cfg(raw):\n    return yaml.load(raw)\n',
            encoding="utf-8",
        )
        fake_key = (
            "-----BEGIN RSA "
            + "PRIVATE KEY-----\n"
            + "MIIEowIBAAKCAQEAvFAKE0SAMPLE0KEY0FOR0REPOSHIELD0DEMO0000001\n"
            + "-----END RSA "
            + "PRIVATE KEY-----\n"
        )
        (ws / "demo_key.pem").write_text(fake_key, encoding="utf-8")

        cfg = Settings(
            app_env="testing",
            gemini_api_key="",
            mongodb_uri="",
            workspace_root=Path(tmp),
            reports_dir=sample_dir,
            ontology_export_dir=sample_dir / "ontology",
            allow_local_fixture_paths=True,
            keep_workspaces=True,
        )
        mcp = RepoShieldMCPClient(
            env_overrides={
                "WORKSPACE_ROOT": str(Path(tmp).resolve()),
                "ALLOW_LOCAL_FIXTURE_PATHS": "true",
                "REPORTS_DIR": str(sample_dir.resolve()),
            }
        )
        deps = WorkflowDeps(
            settings=cfg,
            mcp_client=mcp,
            repository=InMemoryAuditRepository(),
            llm_client=None,
            rag_pipeline=None,
            resolve_dns=False,
        )
        state = execute_audit(
            "https://github.com/example/demo-vuln-app",
            deps=deps,
            audit_id="sample_demo_audit",
            workspace_path=str(ws),
        )
        report = state.get("report")
        if report:
            # Flatten saved paths into reports/samples/
            for ext in ("md", "json", "html"):
                src = sample_dir / "audits" / f"sample_demo_audit.{ext}"
                if src.is_file():
                    shutil.copy2(src, sample_dir / f"sample_demo_audit.{ext}")
            print(f"Sample status={state['status'].value}, risk={report.risk_summary.score}/100, findings={report.risk_summary.total_findings}")
            return 0
        print("Sample audit did not produce a report.")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
