"""CLI script to run RepoShield's golden dataset evaluation and compare against baseline."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

from app.evaluation.harness import (  # noqa: E402
    compare_evaluation_runs,
    run_deterministic_evaluation,
    save_evaluation_result,
)


def main() -> int:
    parser = argparse.ArgumentParser(description="Run RepoShield golden dataset evaluation.")
    parser.add_argument("--golden-dir", type=Path, default=ROOT / "datasets" / "golden")
    parser.add_argument("--output", type=Path, default=ROOT / "reports" / "evaluation" / "latest.json")
    parser.add_argument("--baseline", type=Path, default=None)
    parser.add_argument("--with-rag", action="store_true", help="Also compare 2 Sentence Transformers embedding configs.")
    parser.add_argument("--max-drop", type=float, default=0.05)
    parser.add_argument("--scanners", nargs="+", default=["gitleaks", "osv-scanner", "trivy", "semgrep"])
    args = parser.parse_args()

    result = run_deterministic_evaluation(
        args.golden_dir,
        run_scanners=args.scanners,
        evaluate_rag=args.with_rag,
    )
    save_evaluation_result(result, args.output)
    print(json.dumps(result["metrics"], indent=2))

    # Print any non-passing or failed-scanner cases for immediate CI visibility.
    notable = [c for c in result.get("cases", []) if c.get("outcome") not in ("tp", "tn")]
    if notable:
        print("\nNon-passing cases:")
        for c in notable:
            print(f"  - {c['case_id']} ({c.get('case_type')}): outcome={c.get('outcome')} scanners={c.get('scanners')}")

    if result.get("rag_evaluation"):
        print("\nRAG Embedding Comparison:")
        for label, data in result["rag_evaluation"].items():
            print(f"  {label} ({data['embedding_model']}): Hit@3={data['hit_at_k']}, MRR={data['mrr']}")

    if args.baseline and args.baseline.is_file():
        baseline = json.loads(args.baseline.read_text(encoding="utf-8"))
        comp = compare_evaluation_runs(baseline, result, max_drop=args.max_drop)
        print("\nRegression Check:", json.dumps(comp, indent=2))
        if not comp["passed"]:
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
