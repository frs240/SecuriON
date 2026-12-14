"""Detection-quality evaluation harness (QUALITY_AND_EVALUATION.md).

The blueprint is specific about how this works, and the constraints are the point:

- **Ground truth is independent.** Each case is labelled by reading its source, not by
  asking SecuriON what it found. Using the tool's own output as truth measures nothing.
- **Vulnerable and fixed pairs.** A case is scored on both trees, so a rule that fires
  on everything earns false positives rather than a flattering recall.
- **Per-category, not one aggregate.** A single F1 hides which category is weak.
- **Undefined is undefined.** With no positive or negative cases a metric is ``None``,
  never 0 or 100%.
- **Counts, not claims.** This module computes; it asserts no quality figure of its own.

The corpus ships as ``tests/fixtures/evaluation/corpus.yaml`` plus labelled fixtures.
Adding a case means adding a fixture and labelling it by hand; never by running the
scanner and copying its output back.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from securion.models import Finding


@dataclass(frozen=True)
class GroundTruthCase:
    """One labelled case: a vulnerable fixture, its fixed counterpart, and the rules
    a human expects on the vulnerable one."""

    case_id: str
    category: str
    vulnerable: Path
    fixed: Path | None
    expected_rules: frozenset[str]
    notes: str = ""


@dataclass
class CategoryScore:
    """Confusion counts and derived metrics for one category.

    A metric is ``None`` when its denominator is zero. Reporting 0% recall for a
    category with no vulnerable case would be a fabricated measurement.
    """

    category: str
    true_positives: int = 0
    false_positives: int = 0
    false_negatives: int = 0
    true_negatives: int = 0

    @property
    def precision(self) -> float | None:
        denominator = self.true_positives + self.false_positives
        return self.true_positives / denominator if denominator else None

    @property
    def recall(self) -> float | None:
        denominator = self.true_positives + self.false_negatives
        return self.true_positives / denominator if denominator else None

    @property
    def f1(self) -> float | None:
        precision, recall = self.precision, self.recall
        if precision is None or recall is None or (precision + recall) == 0:
            return None
        return 2 * precision * recall / (precision + recall)

    @property
    def false_positive_rate(self) -> float | None:
        denominator = self.false_positives + self.true_negatives
        return self.false_positives / denominator if denominator else None

    def to_dict(self) -> dict[str, Any]:
        return {
            "category": self.category,
            "true_positives": self.true_positives,
            "false_positives": self.false_positives,
            "false_negatives": self.false_negatives,
            "true_negatives": self.true_negatives,
            "precision": self.precision,
            "recall": self.recall,
            "f1": self.f1,
            "false_positive_rate": self.false_positive_rate,
        }


@dataclass
class CaseResult:
    """What one case yielded, kept so a low score can be explained, not just reported."""

    case_id: str
    category: str
    missed_rules: list[str] = field(default_factory=list)
    unexpected_rules: list[str] = field(default_factory=list)
    fixed_tree_fired: list[str] = field(default_factory=list)
    error: str | None = None


def score_case(
    case: GroundTruthCase,
    vulnerable_findings: list[Finding],
    fixed_findings: list[Finding] | None,
) -> tuple[CategoryScore, CaseResult]:
    """Score one case against its labels.

    Matching is by rule id: the blueprint asks that the matching rule be defined
    before evaluation, and a rule id is the only stable identifier a scanner offers.
    A finding with no rule id cannot be attributed to a case, so it is ignored.
    """
    score = CategoryScore(category=case.category)
    result = CaseResult(case_id=case.case_id, category=case.category)

    reported = {f.source_rule_id for f in vulnerable_findings if f.source_rule_id}
    expected = set(case.expected_rules)

    hit = reported & expected
    missed = expected - reported
    unexpected = reported - expected

    score.true_positives = len(hit)
    score.false_negatives = len(missed)
    score.false_positives = len(unexpected)
    result.missed_rules = sorted(missed)
    result.unexpected_rules = sorted(unexpected)

    if fixed_findings is not None:
        fired_on_fixed = {f.source_rule_id for f in fixed_findings if f.source_rule_id}
        result.fixed_tree_fired = sorted(fired_on_fixed)
        # A rule that fires on the fixed tree is a false positive whatever the
        # vulnerable tree showed.
        score.false_positives += len(fired_on_fixed)
        score.true_negatives = 0 if fired_on_fixed else 1
    return score, result


def evaluate(cases: list[GroundTruthCase], scan: Any) -> dict[str, Any]:
    """Run every case through ``scan`` and aggregate the scores.

    ``scan`` takes a ``Path`` and returns findings. Injecting it keeps the harness
    independent of how a scan is performed, so it can be pointed at a stub in tests
    or at the real adapters in a benchmark run.
    """
    by_category: dict[str, CategoryScore] = defaultdict(lambda: CategoryScore(category=""))
    results: list[CaseResult] = []

    for case in cases:
        try:
            vulnerable_findings = scan(case.vulnerable)
            fixed_findings = scan(case.fixed) if case.fixed is not None else None
        except Exception as exc:
            results.append(CaseResult(case_id=case.case_id, category=case.category, error=str(exc)))
            continue

        score, result = score_case(case, vulnerable_findings, fixed_findings)
        results.append(result)

        aggregate = by_category[case.category]
        aggregate.category = case.category
        aggregate.true_positives += score.true_positives
        aggregate.false_positives += score.false_positives
        aggregate.false_negatives += score.false_negatives
        aggregate.true_negatives += score.true_negatives

    return {
        "cases": len(cases),
        "per_category": {
            category: by_category[category].to_dict() for category in sorted(by_category)
        },
        "details": [
            {
                "case_id": r.case_id,
                "category": r.category,
                "missed_rules": r.missed_rules,
                "unexpected_rules": r.unexpected_rules,
                "fixed_tree_fired": r.fixed_tree_fired,
                "error": r.error,
            }
            for r in results
        ],
        "disclaimer": (
            "These figures describe this labelled corpus only. A scanner comparison is "
            "not ground truth, and no finite corpus proves a scanner's accuracy on "
            "other code."
        ),
    }


def load_corpus(manifest: Path) -> list[GroundTruthCase]:
    """Read a corpus manifest and resolve its fixture paths.

    A case naming a fixture that is not there, or declaring no expected rule, is
    rejected rather than silently scored as a miss: a typo in the manifest would
    otherwise be indistinguishable from a detection failure.
    """
    raw = yaml.safe_load(manifest.read_text(encoding="utf-8")) or {}
    entries = raw.get("cases") or []
    root = manifest.parent

    cases: list[GroundTruthCase] = []
    for entry in entries:
        case_id = entry.get("id", "<unnamed>")
        expected = entry.get("expected_rules") or []
        if not expected:
            raise ValueError(
                f"case {case_id!r} declares no expected_rules; label the fixture by hand"
            )

        vulnerable = root / entry["vulnerable"]
        if not vulnerable.exists():
            raise ValueError(f"case {case_id!r} names a missing fixture: {entry['vulnerable']}")

        fixed_name = entry.get("fixed")
        fixed = root / fixed_name if fixed_name else None
        if fixed is not None and not fixed.exists():
            raise ValueError(f"case {case_id!r} names a missing fixed fixture: {fixed_name}")

        cases.append(
            GroundTruthCase(
                case_id=case_id,
                category=entry["category"],
                vulnerable=vulnerable,
                fixed=fixed,
                expected_rules=frozenset(expected),
                notes=entry.get("notes", ""),
            )
        )
    return cases


def render_text(report: dict[str, Any]) -> str:
    """Human-readable summary, ASCII-only, with undefined metrics labelled."""
    header = (
        f"{'category':28} {'cases':>5} {'TP':>3} {'FP':>3} {'FN':>3} "
        f"{'precision':>9} {'recall':>7} {'F1':>6}"
    )
    counts: dict[str, int] = defaultdict(int)
    for detail in report["details"]:
        counts[detail["category"]] += 1

    lines = [f"Cases evaluated: {report['cases']}", "", header, "-" * len(header)]
    for category, score in report["per_category"].items():
        lines.append(
            f"{category:28} {counts[category]:>5} {score['true_positives']:>3} "
            f"{score['false_positives']:>3} {score['false_negatives']:>3} "
            f"{_fmt(score['precision']):>9} {_fmt(score['recall']):>7} {_fmt(score['f1']):>6}"
        )
    lines += ["", report["disclaimer"]]
    return "\n".join(lines)


#: Placeholders a fixture may carry where a credential-shaped value has to be. The
#: file in git must not contain the literal (push protection rejects it) but the file
#: that is scanned must (the detector reads text). :func:`expand_markers` bridges that.
MARKERS: dict[str, str] = {
    "@@github-token@@": "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8",
    "@@private-key@@": (
        "-----BEGIN RSA " + "PRIVATE KEY-----\n"
        "MIIEowIBAAKCAQEA1234567890abcdefghijklmnopqrstuvwxyz\n"
        "-----END RSA " + "PRIVATE KEY-----"
    ),
    "@@hardcoded-credential@@": "hunter2-not-a-real-password",
}


def expand_markers(root: Path) -> Path:
    """Copy ``root`` to a temporary tree with every marker replaced by its value.

    Returns the new tree. The source is never modified: a corpus is input, and a run
    that rewrote it would silently change what the next run measures.
    """
    import shutil
    import tempfile

    target = Path(tempfile.mkdtemp(prefix="securion-corpus-")) / root.name
    shutil.copytree(root, target)

    for path in sorted(target.rglob("*")):
        if not path.is_file():
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue  # A binary asset is copied as bytes by copytree; leave it alone.
        replaced = text
        for marker, value in MARKERS.items():
            replaced = replaced.replace(marker, value)
        if replaced != text:
            path.write_text(replaced, encoding="utf-8")
    return target


def scan_with_adapters(root: Path, adapter_ids: list[str] | None = None) -> list[Finding]:
    """Score against the real engines: run SecuriON's code adapters over ``root``.

    Markers are expanded first, so a fixture that must not carry a credential literal
    in git still presents one to the scanner.

    Kept out of :func:`evaluate` so the harness stays testable without Semgrep. This
    is the callable a benchmark run passes in. Raw engine output goes to a temporary
    directory: the corpus is input, not a place to leave artifacts.
    """
    import tempfile

    from securion.core.orchestrator import Orchestrator
    from securion.services.code_scan import CHECK_GROUPS

    ids = adapter_ids or ["semgrep", *CHECK_GROUPS["secrets"]]
    expanded = expand_markers(root)
    with tempfile.TemporaryDirectory(prefix="securion-evaluation-") as staging:
        result = Orchestrator().run_code_scan(
            path=expanded, adapter_ids=ids, raw_root=Path(staging)
        )
    return list(result.findings)


def _fmt(value: float | None) -> str:
    return "undefined" if value is None else f"{value:.2f}"


__all__ = [
    "MARKERS",
    "CaseResult",
    "CategoryScore",
    "GroundTruthCase",
    "evaluate",
    "expand_markers",
    "load_corpus",
    "render_text",
    "scan_with_adapters",
    "score_case",
]
