"""Run the labelled evaluation corpus against the real engines.

Not a test: a benchmark runner. `pytest tests/unit/test_evaluation.py` proves the
harness arithmetic; this proves what the engines actually do on the corpus.

Usage:
    python scripts/evaluate_corpus.py            # real adapters (needs Semgrep)
    python scripts/evaluate_corpus.py --json out.json
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from securion.evaluation import (  # noqa: E402
    evaluate,
    load_corpus,
    render_text,
    scan_with_adapters,
)

CORPUS = ROOT / "tests" / "fixtures" / "evaluation" / "corpus.yaml"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--corpus", type=Path, default=CORPUS)
    parser.add_argument("--json", type=Path, default=None)
    parser.add_argument(
        "--adapters",
        default="semgrep,securion-secrets",
        help="comma-separated adapter ids, or 'stub' for a null scanner",
    )
    args = parser.parse_args()

    cases = load_corpus(args.corpus)
    if args.adapters.strip() == "stub":
        scan = lambda _: []  # noqa: E731 - a deliberately empty scanner
    else:
        ids = [name.strip() for name in args.adapters.split(",") if name.strip()]
        scan = lambda root: scan_with_adapters(root, ids)  # noqa: E731

    report = evaluate(cases, scan)
    print(render_text(report))

    failures = [d for d in report["details"] if d["error"]]
    if failures:
        print("\nCases that raised:")
        for detail in failures:
            print(f"  {detail['case_id']}: {detail['error']}")

    unexplained = [d for d in report["details"] if d["missed_rules"] or d["fixed_tree_fired"]]
    if unexplained:
        print("\nCases with a miss or a fixed-tree hit:")
        for detail in unexplained:
            print(
                f"  {detail['case_id']}: missed={detail['missed_rules']} "
                f"fixed_tree_fired={detail['fixed_tree_fired']} "
                f"unexpected={detail['unexpected_rules']}"
            )

    if args.json:
        args.json.write_text(json.dumps(report, indent=2), encoding="utf-8")
        print(f"\nWrote {args.json}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
