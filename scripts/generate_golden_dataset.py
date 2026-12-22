"""Generate 32 curated golden dataset fixtures under datasets/golden/ for reproducible evaluation."""

from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
GOLDEN_DIR = ROOT / "datasets" / "golden"

# Construct synthetic test-only secret tokens dynamically so static repo checks don't flag real keys.
FAKE_PRIVATE_KEY = (
    "-----BEGIN RSA "
    + "PRIVATE KEY-----\n"
    + "MIIEowIBAAKCAQEAvFAKE0TEST0KEY0ONLY0FOR0GITLEAKS0EVALUATION00001\n"
    + "-----END RSA "
    + "PRIVATE KEY-----\n"
)
FAKE_AWS_KEY = "AKIA" + "IOSFODNN7EXAMPLE"
FAKE_STRIPE_LIKE = "sk_live_" + "51H9xYzFAKE0KEY0FOR0TESTING000001"
FAKE_GH_TOKEN = "ghp_" + "A1B2C3D4E5F6G7H8I9J0K1L2M3N4O5P6Q7R8"


def _write_case(case_id: str, files: dict[str, str]) -> str:
    case_dir = GOLDEN_DIR / "fixtures" / case_id
    case_dir.mkdir(parents=True, exist_ok=True)
    for rel, content in files.items():
        fpath = case_dir / rel
        fpath.parent.mkdir(parents=True, exist_ok=True)
        fpath.write_text(content, encoding="utf-8")
    return f"fixtures/{case_id}"


def main() -> None:
    cases: list[dict] = []

    # --- 1. Vulnerable code (SAST - Semgrep) [9 cases] ---
    vuln_code_cases = [
        ("sast_01_python_sqli", {"app.py": 'def get_user(cur, uid):\n    cur.execute(f"SELECT * FROM users WHERE id = {uid}")\n'}, ["CWE-89"], "high"),
        ("sast_02_python_shell_true", {"runner.py": 'import subprocess\ndef run(cmd):\n    return subprocess.run(cmd, shell=True)\n'}, ["CWE-78"], "high"),
        ("sast_03_python_eval", {"calc.py": 'def calculate(expr):\n    return eval(expr)\n'}, ["CWE-95"], "high"),
        ("sast_04_python_exec", {"plugin.py": 'def load_plugin(src):\n    exec(src)\n'}, ["CWE-95"], "high"),
        ("sast_05_python_pickle", {"cache.py": 'import pickle\ndef restore(blob):\n    return pickle.loads(blob)\n'}, ["CWE-502"], "high"),
        ("sast_06_python_yaml_unsafe", {"cfg.py": 'import yaml\ndef read_cfg(raw):\n    return yaml.load(raw)\n'}, ["CWE-502"], "high"),
        ("sast_07_python_weak_md5", {"hasher.py": 'import hashlib\ndef digest(val):\n    return hashlib.md5(val.encode()).hexdigest()\n'}, ["CWE-327"], "medium"),
        ("sast_08_python_tls_verify_false", {"client.py": 'import requests\ndef fetch(url):\n    return requests.get(url, verify=False)\n'}, ["CWE-295"], "medium"),
        ("sast_09_js_eval", {"index.js": 'export function parse(s) { return eval(s); }\n'}, ["CWE-95"], "high"),
    ]
    for cid, files, cwes, sev in vuln_code_cases:
        rel = _write_case(cid, files)
        cases.append({
            "case_id": cid,
            "case_type": "vulnerable_code",
            "fixture_dir": rel,
            "scanners": ["semgrep"],
            "expect_finding": True,
            "expected_categories": ["sast"],
            "expected_cwes": cwes,
            "expected_severity": sev,
        })

    # --- 2. Safe code baselines [8 cases] ---
    safe_code_cases = [
        ("safe_01_python_param_sql", {"app.py": 'def get_user(cur, uid):\n    cur.execute("SELECT * FROM users WHERE id = ?", (uid,))\n'}),
        ("safe_02_python_shell_false", {"runner.py": 'import subprocess\ndef run(arg):\n    return subprocess.run(["echo", arg], shell=False, check=True)\n'}),
        ("safe_03_python_json_loads", {"cache.py": 'import json\ndef restore(blob):\n    return json.loads(blob)\n'}),
        ("safe_04_python_yaml_safe_load", {"cfg.py": 'import yaml\ndef read_cfg(raw):\n    return yaml.safe_load(raw)\n'}),
        ("safe_05_python_sha256", {"hasher.py": 'import hashlib\ndef digest(val):\n    return hashlib.sha256(val.encode()).hexdigest()\n'}),
        ("safe_06_python_tls_verify_true", {"client.py": 'import requests\ndef fetch(url):\n    return requests.get(url, verify=True, timeout=10)\n'}),
        ("safe_07_js_json_parse", {"index.js": 'export function parse(s) { return JSON.parse(s); }\n'}),
        ("safe_08_python_env_config", {"settings.py": 'import os\nAPI_KEY = os.environ.get("API_KEY", "")\n'}),
    ]
    for cid, files in safe_code_cases:
        rel = _write_case(cid, files)
        cases.append({
            "case_id": cid,
            "case_type": "safe_code",
            "fixture_dir": rel,
            "scanners": ["gitleaks", "semgrep"],
            "expect_finding": False,
            "expected_categories": [],
            "expected_cwes": [],
            "expected_severity": "none",
        })

    # --- 3. Secret leakage cases (Gitleaks) [4 cases] ---
    secret_cases = [
        ("secret_01_rsa_private_key", {"keys/id_rsa.pem": FAKE_PRIVATE_KEY}),
        ("secret_02_aws_access_key", {"config.py": f'AWS_ACCESS_KEY_ID = "{FAKE_AWS_KEY}"\n'}),
        ("secret_03_github_token", {"ci.env": f'GITHUB_TOKEN={FAKE_GH_TOKEN}\n'}),
        ("secret_04_stripe_live_key", {"billing.py": f'STRIPE_KEY = "{FAKE_STRIPE_LIKE}"\n'}),
    ]
    for cid, files in secret_cases:
        rel = _write_case(cid, files)
        cases.append({
            "case_id": cid,
            "case_type": "secret_leak",
            "fixture_dir": rel,
            "scanners": ["gitleaks"],
            "expect_finding": True,
            "expected_categories": ["secret"],
            "expected_cwes": ["CWE-798"],
            "expected_severity": "high",
        })

    # --- 4. Vulnerable dependencies (OSV-Scanner + Trivy) [6 cases] ---
    vuln_dep_cases = [
        ("dep_vuln_01_requests", {"requirements.txt": "requests==2.19.1\n"}, ["requests"]),
        ("dep_vuln_02_pyyaml", {"requirements.txt": "PyYAML==5.3.1\n"}, ["pyyaml"]),
        ("dep_vuln_03_urllib3", {"requirements.txt": "urllib3==1.24.1\n"}, ["urllib3"]),
        ("dep_vuln_04_jinja2", {"requirements.txt": "Jinja2==2.10\n"}, ["jinja2"]),
        ("dep_vuln_05_flask", {"requirements.txt": "Flask==0.12.2\n"}, ["flask"]),
        ("dep_vuln_06_django", {"requirements.txt": "Django==2.2.0\n"}, ["django"]),
    ]
    for cid, files, pkgs in vuln_dep_cases:
        rel = _write_case(cid, files)
        cases.append({
            "case_id": cid,
            "case_type": "vulnerable_dependency",
            "fixture_dir": rel,
            "scanners": ["osv-scanner", "trivy"],
            "expect_finding": True,
            "expected_categories": ["dependency"],
            "expected_packages": pkgs,
            "expected_severity": "high",
        })

    # --- 5. False-positive trap / safe docs cases [5 cases] ---
    fp_cases = [
        ("fp_01_comment_only_password", {"README.md": "# Setup\nSet `PASSWORD` in your environment before running.\n"}),
        ("fp_02_placeholder_env", {".env.example": "GEMINI_API_KEY=\nMONGODB_URI=\nGITHUB_TOKEN=\n"}),
        ("fp_03_docstring_mention", {"auth.py": '"""Do not store API_KEY values directly in code."""\ndef load():\n    return None\n'}),
        ("fp_04_safe_math_module", {"math_utils.py": "def add(a: int, b: int) -> int:\n    return a + b\n"}),
        ("fp_05_clean_requirements_comment", {"requirements.txt": "# No external packages required yet\n"}),
    ]
    for cid, files in fp_cases:
        rel = _write_case(cid, files)
        cases.append({
            "case_id": cid,
            "case_type": "false_positive_trap",
            "fixture_dir": rel,
            "scanners": ["gitleaks", "osv-scanner"],
            "expect_finding": False,
            "expected_categories": [],
            "expected_cwes": [],
            "expected_severity": "none",
        })

    manifest = {
        "name": "RepoShield Golden Evaluation Dataset",
        "version": "1.0.0",
        "total_cases": len(cases),
        "cases": cases,
    }
    GOLDEN_DIR.mkdir(parents=True, exist_ok=True)
    (GOLDEN_DIR / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    print(f"Generated {len(cases)} golden fixtures under {GOLDEN_DIR}")


if __name__ == "__main__":
    main()
