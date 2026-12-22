"""Evaluation suite tests verifying golden dataset structure and regression logic."""

from __future__ import annotations

from pathlib import Path

import pytest

from app.evaluation.harness import (
    compare_evaluation_runs,
    load_golden_manifest,
    run_deterministic_evaluation,
)


def test_golden_manifest_has_at_least_30_curated_cases():
    golden_dir = Path(__file__).resolve().parents[3] / "datasets" / "golden"
    manifest_path = golden_dir / "manifest.json"
    assert manifest_path.is_file(), "Run scripts/generate_golden_dataset.py first"
    cases = load_golden_manifest(manifest_path)
    assert len(cases) >= 30
    case_types = {c["case_type"] for c in cases}
    assert {"vulnerable_code", "safe_code", "secret_leak", "vulnerable_dependency", "false_positive_trap"}.issubset(
        case_types
    )
    for case in cases:
        fixture_dir = golden_dir / case["fixture_dir"]
        assert fixture_dir.is_dir(), f"Missing fixture directory for {case['case_id']}"


@pytest.mark.evaluation
def test_deterministic_golden_evaluation_meets_minimum_bar():
    golden_dir = Path(__file__).resolve().parents[3] / "datasets" / "golden"
    result = run_deterministic_evaluation(
        golden_dir,
        run_scanners=["gitleaks", "osv-scanner", "trivy"],
        evaluate_rag=False,
    )
    metrics = result["metrics"]
    assert metrics["cases_evaluated"] > 0
    assert metrics["tool_execution_success_rate"] >= 0.8
    assert compare_evaluation_runs(result, result)["passed"] is True
