"""Unit tests for RAG document loading/chunking and evaluation metrics/regression."""

from __future__ import annotations

from pathlib import Path

from app.evaluation.harness import (
    compare_evaluation_runs,
    compute_classification_metrics,
    evaluate_case_findings,
    evaluate_llm_explanation,
)
from app.rag.pipeline import chunk_text, load_knowledge_documents


def test_chunk_text_overlap_and_bounds():
    text = ("Security guidance sentence. " * 60).strip()
    chunks = chunk_text(text, chunk_size=250, chunk_overlap=50)
    assert len(chunks) > 3
    assert all(len(c) <= 260 for c in chunks)


def test_load_curated_knowledge_base():
    kb_dir = Path(__file__).resolve().parents[3] / "knowledge_base" / "documents"
    docs = load_knowledge_documents(kb_dir)
    assert len(docs) >= 10
    cwes = {d.cwe_id for d in docs}
    assert "CWE-89" in cwes
    assert "CWE-78" in cwes
    assert "CWE-798" in cwes


def test_classification_metrics():
    m = compute_classification_metrics(tp=8, fp=2, tn=10, fn=0)
    assert m["precision"] == 0.8
    assert m["recall"] == 1.0
    assert round(m["f1"], 4) == 0.8889
    assert m["false_positive_rate"] == round(2 / 12, 4)


def test_evaluate_case_findings():
    case = {
        "case_id": "dep_1",
        "case_type": "vulnerable_dependency",
        "expect_finding": True,
        "expected_categories": ["dependency"],
        "expected_packages": ["requests"],
    }
    res = evaluate_case_findings(
        case,
        [{"category": "dependency", "cwe_ids": [], "dependency": {"package_name": "requests"}}],
    )
    assert res["outcome"] == "tp"


def test_evaluate_llm_explanation_catches_hallucinations():
    finding = {
        "finding_id": "f1",
        "category": "dependency",
        "cve_ids": ["CVE-2018-18074"],
        "evidence": {},
    }
    bad = evaluate_llm_explanation(
        finding,
        "Related to CVE-2099-99999.",
        "Upgrade to 9.9.9 immediately.",
        allowed_fixed_version="",
    )
    assert bad["grounded"] is False
    assert "CVE-2099-99999" in bad["hallucinated_cves"]
    assert bad["hallucinated_version"] is True

    good = evaluate_llm_explanation(
        finding,
        "This matches CVE-2018-18074 in the requests package.",
        "Check the vendor advisory for guidance because no fixed version is listed.",
        allowed_fixed_version="",
    )
    assert good["grounded"] is True
    assert good["score"] == 1.0


def test_regression_comparator():
    baseline = {"metrics": {"precision": 0.95, "recall": 0.95, "f1": 0.95, "false_positive_rate": 0.05}}
    ok = {"metrics": {"precision": 0.93, "recall": 0.95, "f1": 0.94, "false_positive_rate": 0.06}}
    bad = {"metrics": {"precision": 0.70, "recall": 0.90, "f1": 0.79, "false_positive_rate": 0.25}}
    assert compare_evaluation_runs(baseline, ok, max_drop=0.05)["passed"] is True
    comp_bad = compare_evaluation_runs(baseline, bad, max_drop=0.05)
    assert comp_bad["passed"] is False
    assert comp_bad["failure_class"] == "evaluation_failure"
