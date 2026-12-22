"""Golden dataset evaluation harness, metrics, LLM explanation evaluator, and regression detector."""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from app.config.settings import Settings, get_settings
from app.models.domain import FailureClass, FindingCategory, ScannerStatus
from app.rag.pipeline import compare_embedding_configs
from app.tools import scanners

_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
_VERSION_RE = re.compile(r"\b\d+\.\d+(?:\.\d+)?\b")


def load_golden_manifest(manifest_path: Path) -> list[dict[str, Any]]:
    data = json.loads(manifest_path.read_text(encoding="utf-8"))
    if isinstance(data, dict) and "cases" in data:
        return list(data["cases"])
    if isinstance(data, list):
        return data
    raise ValueError(f"Unsupported golden manifest structure in {manifest_path}")


def compute_classification_metrics(tp: int, fp: int, tn: int, fn: int) -> dict[str, float]:
    precision = tp / (tp + fp) if (tp + fp) > 0 else (1.0 if fn == 0 else 0.0)
    recall = tp / (tp + fn) if (tp + fn) > 0 else 1.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    accuracy = (tp + tn) / (tp + fp + tn + fn) if (tp + fp + tn + fn) > 0 else 0.0
    return {
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "false_positive_rate": round(fpr, 4),
        "accuracy": round(accuracy, 4),
    }


def evaluate_case_findings(
    case: dict[str, Any],
    actual_findings: list[dict[str, Any]],
) -> dict[str, Any]:
    """Compare scanner findings for one golden case against its expected label."""
    expect_vuln = bool(case.get("expect_finding", False))
    expected_categories = {str(c).lower() for c in case.get("expected_categories", [])}
    expected_cwes = {str(c).upper() for c in case.get("expected_cwes", [])}
    expected_packages = {str(p).lower() for p in case.get("expected_packages", [])}

    detected = len(actual_findings) > 0
    matched_category = True
    if expect_vuln and expected_categories:
        actual_cats = {str(f.get("category", "")).lower() for f in actual_findings}
        matched_category = bool(actual_cats & expected_categories)

    matched_cwe = True
    if expect_vuln and expected_cwes:
        actual_cwes = {str(c).upper() for f in actual_findings for c in (f.get("cwe_ids") or [])}
        matched_cwe = bool(actual_cwes & expected_cwes)

    matched_pkg = True
    if expect_vuln and expected_packages:
        actual_pkgs = {
            str((f.get("dependency") or {}).get("package_name", "")).lower()
            for f in actual_findings
            if f.get("dependency")
        }
        matched_pkg = bool(actual_pkgs & expected_packages)

    if expect_vuln:
        is_hit = detected and matched_category and matched_pkg
        outcome = "tp" if is_hit else "fn"
    else:
        outcome = "fp" if detected else "tn"

    return {
        "case_id": case["case_id"],
        "case_type": case.get("case_type", "unknown"),
        "expect_finding": expect_vuln,
        "actual_count": len(actual_findings),
        "matched_category": matched_category,
        "matched_cwe": matched_cwe,
        "matched_package": matched_pkg,
        "outcome": outcome,
    }


def evaluate_llm_explanation(
    finding: dict[str, Any],
    explanation: str,
    remediation: str,
    *,
    allowed_fixed_version: str = "",
) -> dict[str, Any]:
    """Evaluate LLM-generated explanation separately from deterministic detection.

    Checks:
    - Explanation and remediation are non-empty and reasonably concise.
    - No hallucinated CVE IDs absent from the scanner evidence.
    - No invented fixed versions when advisory metadata has none.
    """
    evidence_cves = {str(c).upper() for c in (finding.get("cve_ids") or [])}
    evidence_cves |= {str(c).upper() for c in _CVE_RE.findall(json.dumps(finding.get("evidence", {})))}
    mentioned_cves = {c.upper() for c in _CVE_RE.findall(f"{explanation} {remediation}")}
    hallucinated_cves = sorted(mentioned_cves - evidence_cves)

    hallucinated_version = False
    if finding.get("category") == FindingCategory.DEPENDENCY.value and not allowed_fixed_version:
        # Flag suspicious "upgrade to X.Y.Z" claims when no fixed version is provided in evidence.
        upgrade_claims = re.findall(r"(?:upgrade|update|bump|fix(?:ed)?\s+in)\s+(?:to\s+)?v?(\d+\.\d+(?:\.\d+)?)", remediation, re.I)
        if upgrade_claims:
            hallucinated_version = True

    non_empty = bool(explanation.strip()) and bool(remediation.strip())
    grounded = not hallucinated_cves and not hallucinated_version
    return {
        "finding_id": finding.get("finding_id", ""),
        "non_empty": non_empty,
        "grounded": grounded,
        "hallucinated_cves": hallucinated_cves,
        "hallucinated_version": hallucinated_version,
        "score": 1.0 if (non_empty and grounded) else (0.5 if non_empty else 0.0),
    }


def run_deterministic_evaluation(
    golden_dir: Path,
    *,
    settings: Settings | None = None,
    run_scanners: list[str] | None = None,
    evaluate_rag: bool = False,
    rag_configs: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Run deterministic scanners across all curated golden fixtures and compute metrics."""
    cfg = (settings or get_settings()).model_copy(update={"allow_local_fixture_paths": True})
    manifest_path = golden_dir / "manifest.json"
    cases = load_golden_manifest(manifest_path)

    active_scanners = run_scanners or ["gitleaks", "osv-scanner", "trivy", "semgrep"]
    scanner_fns = {
        "gitleaks": scanners.run_gitleaks,
        "osv-scanner": scanners.run_osv_scanner,
        "trivy": scanners.run_trivy,
        "semgrep": scanners.run_semgrep,
    }

    tp = fp = tn = fn = 0
    dep_correct = dep_total = 0
    vuln_correct = vuln_total = 0
    tool_attempts = tool_success = tool_unavailable = 0
    case_results: list[dict[str, Any]] = []

    for case in cases:
        fixture_path = (golden_dir / case["fixture_dir"]).resolve()
        case_findings: list[dict[str, Any]] = []
        requested = case.get("scanners") or active_scanners
        executed_scanners: dict[str, str] = {}

        for sc_name in requested:
            if sc_name not in active_scanners or sc_name not in scanner_fns:
                continue
            tool_attempts += 1
            res = scanner_fns[sc_name](fixture_path, settings=cfg)
            executed_scanners[sc_name] = res.status.value
            if res.status == ScannerStatus.SUCCESS:
                tool_success += 1
                case_findings.extend(f.model_dump(mode="json") for f in res.findings)
            elif res.status == ScannerStatus.UNAVAILABLE:
                tool_unavailable += 1

        # Skip scoring cases whose ONLY required scanner is unavailable on this OS (e.g. Semgrep on Windows).
        all_unavailable = bool(executed_scanners) and all(v == ScannerStatus.UNAVAILABLE.value for v in executed_scanners.values())
        if all_unavailable:
            case_results.append(
                {
                    "case_id": case["case_id"],
                    "case_type": case.get("case_type", "unknown"),
                    "outcome": "skipped_unavailable",
                    "scanners": executed_scanners,
                }
            )
            continue

        ev = evaluate_case_findings(case, case_findings)
        ev["scanners"] = executed_scanners
        case_results.append(ev)

        if ev["outcome"] == "tp":
            tp += 1
        elif ev["outcome"] == "fp":
            fp += 1
        elif ev["outcome"] == "tn":
            tn += 1
        elif ev["outcome"] == "fn":
            fn += 1

        if case.get("case_type") in ("vulnerable_dependency", "safe_dependency"):
            dep_total += 1
            if ev["outcome"] in ("tp", "tn"):
                dep_correct += 1
        else:
            vuln_total += 1
            if ev["outcome"] in ("tp", "tn"):
                vuln_correct += 1

    metrics = compute_classification_metrics(tp, fp, tn, fn)
    metrics["vulnerability_detection_accuracy"] = round(vuln_correct / vuln_total, 4) if vuln_total else 0.0
    metrics["dependency_detection_accuracy"] = round(dep_correct / dep_total, 4) if dep_total else 0.0
    available_attempts = tool_attempts - tool_unavailable
    metrics["tool_execution_success_rate"] = (
        round(tool_success / available_attempts, 4) if available_attempts > 0 else 0.0
    )
    metrics["tool_unavailable_count"] = tool_unavailable
    metrics["cases_total"] = len(cases)
    metrics["cases_evaluated"] = tp + fp + tn + fn
    metrics["cases_skipped_unavailable"] = len(cases) - (tp + fp + tn + fn)

    rag_results: dict[str, Any] = {}
    if evaluate_rag:
        rag_queries = [
            {"query": "parameterized queries SQL injection f-string execute", "expected_cwe": "CWE-89"},
            {"query": "subprocess shell=True OS command injection", "expected_cwe": "CWE-78"},
            {"query": "hardcoded API key rotate secret .env gitleaks", "expected_cwe": "CWE-798"},
            {"query": "pickle.loads yaml.load unsafe deserialization", "expected_cwe": "CWE-502"},
            {"query": "weak hash MD5 SHA1 TLS verify false", "expected_cwe": "CWE-327"},
            {"query": "SSRF internal IP cloud metadata allowlist", "expected_cwe": "CWE-918"},
            {"query": "path traversal symlink workspace root containment", "expected_cwe": "CWE-22"},
            {"query": "transitive dependency CVE upgrade SBOM lockfile", "expected_cwe": "CWE-1395"},
            {"query": "XSS innerHTML output encoding CSP", "expected_cwe": "CWE-79"},
            {"query": "Docker non-root container cap-drop misconfiguration", "expected_cwe": "CWE-16"},
        ]
        rag_results = compare_embedding_configs(rag_queries, settings=cfg, configs=rag_configs, top_k=3)

    return {
        "timestamp": datetime.now(UTC).isoformat(),
        "scanners_requested": active_scanners,
        "metrics": metrics,
        "rag_evaluation": rag_results,
        "cases": case_results,
    }


def compare_evaluation_runs(
    baseline: dict[str, Any],
    current: dict[str, Any],
    *,
    max_drop: float = 0.05,
) -> dict[str, Any]:
    """Compare two evaluation JSON reports and flag any metric regressions."""
    b_metrics = baseline.get("metrics") or {}
    c_metrics = current.get("metrics") or {}
    regressions: list[str] = []
    deltas: dict[str, float] = {}

    # Metrics where higher is better.
    for key in ("precision", "recall", "f1", "accuracy", "dependency_detection_accuracy", "tool_execution_success_rate"):
        if key in b_metrics and key in c_metrics:
            diff = round(float(c_metrics[key]) - float(b_metrics[key]), 4)
            deltas[key] = diff
            if diff < -max_drop:
                regressions.append(f"{key} regressed by {diff:+.4f} (baseline={b_metrics[key]}, current={c_metrics[key]})")

    # Metrics where lower is better.
    if "false_positive_rate" in b_metrics and "false_positive_rate" in c_metrics:
        diff = round(float(c_metrics["false_positive_rate"]) - float(b_metrics["false_positive_rate"]), 4)
        deltas["false_positive_rate"] = diff
        if diff > max_drop:
            regressions.append(
                f"false_positive_rate increased by {diff:+.4f} (baseline={b_metrics['false_positive_rate']}, current={c_metrics['false_positive_rate']})"
            )

    return {
        "passed": len(regressions) == 0,
        "max_drop_threshold": max_drop,
        "deltas": deltas,
        "regressions": regressions,
        "failure_class": None if not regressions else FailureClass.EVALUATION_FAILURE.value,
    }


def save_evaluation_result(result: dict[str, Any], output_path: Path) -> None:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(result, indent=2), encoding="utf-8")
