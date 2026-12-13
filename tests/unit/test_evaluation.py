"""Tests for the detection-quality harness (QUALITY_AND_EVALUATION.md section 3).

The harness must be honest about what it cannot measure: a metric with a zero
denominator is ``None``, not 0 or 100%, and the corpus is a fixed hand-picked set,
so no test here asserts a claim about the scanner beyond that corpus.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from securion.evaluation import (
    CategoryScore,
    GroundTruthCase,
    evaluate,
    load_corpus,
    render_text,
    score_case,
)
from securion.models import Finding


def make_finding(rule_id: str | None, path: str = "fixture.py") -> Finding:
    from securion.models import CodeLocation

    return Finding(
        title="t",
        category="injection",
        asset_id="asset",
        source_rule_id=rule_id,
        code_location=CodeLocation(file_path=path, start_line=1),
    )


def case(
    expected: set[str], vulnerable: str = "v.py", fixed: str | None = "f.py"
) -> GroundTruthCase:
    return GroundTruthCase(
        case_id="case-1",
        category="injection",
        vulnerable=Path(vulnerable),
        fixed=Path(fixed) if fixed else None,
        expected_rules=frozenset(expected),
    )


class TestScoreCase:
    def test_expected_rule_reported_is_a_true_positive(self) -> None:
        score, result = score_case(case({"rule.a"}), [make_finding("rule.a")], [make_finding(None)])

        assert score.true_positives == 1
        assert score.false_positives == 0
        assert score.false_negatives == 0
        assert result.missed_rules == []
        assert result.unexpected_rules == []

    def test_expected_rule_not_reported_is_a_false_negative(self) -> None:
        score, result = score_case(case({"rule.a", "rule.b"}), [make_finding("rule.a")], None)

        assert score.true_positives == 1
        assert score.false_negatives == 1
        assert result.missed_rules == ["rule.b"]

    def test_reported_rule_that_was_not_expected_is_a_false_positive(self) -> None:
        score, result = score_case(
            case({"rule.a"}), [make_finding("rule.a"), make_finding("rule.noise")], None
        )

        assert score.true_positives == 1
        assert score.false_positives == 1
        assert result.unexpected_rules == ["rule.noise"]

    def test_rule_that_also_fires_on_the_fixed_tree_is_a_false_positive(self) -> None:
        score, result = score_case(
            case({"rule.a"}), [make_finding("rule.a")], [make_finding("rule.a")]
        )

        assert score.false_positives == 1
        assert score.true_negatives == 0
        assert result.fixed_tree_fired == ["rule.a"]

    def test_quiet_fixed_tree_is_a_true_negative(self) -> None:
        score, _ = score_case(case({"rule.a"}), [make_finding("rule.a")], [])

        assert score.true_negatives == 1
        assert score.false_positives == 0

    def test_finding_without_a_rule_id_is_not_counted(self) -> None:
        score, _ = score_case(case({"rule.a"}), [make_finding(None), make_finding("rule.a")], None)

        assert score.true_positives == 1
        assert score.false_positives == 0


class TestMetrics:
    def test_precision_and_recall_are_computed_from_the_counts(self) -> None:
        score = CategoryScore("c", true_positives=3, false_positives=1, false_negatives=1)

        assert score.precision == pytest.approx(0.75)
        assert score.recall == pytest.approx(0.75)
        assert score.f1 == pytest.approx(0.75)

    def test_false_positive_rate_uses_negatives(self) -> None:
        score = CategoryScore("c", true_positives=1, false_positives=1, true_negatives=3)

        assert score.false_positive_rate == pytest.approx(0.25)

    def test_precision_is_undefined_without_predictions(self) -> None:
        """No reported findings means precision is undefined, not 0%."""
        score = CategoryScore("c", true_positives=0, false_positives=0, false_negatives=2)

        assert score.precision is None
        assert score.recall == 0.0

    def test_recall_is_undefined_without_vulnerable_cases(self) -> None:
        score = CategoryScore("c", true_positives=0, false_positives=0, true_negatives=1)

        assert score.recall is None
        assert score.false_positive_rate == 0.0

    def test_f1_is_undefined_when_precision_and_recall_are_both_zero(self) -> None:
        score = CategoryScore("c", true_positives=0, false_positives=1, false_negatives=1)

        assert score.precision == 0.0
        assert score.recall == 0.0
        assert score.f1 is None

    def test_undefined_metrics_survive_serialisation_as_null(self) -> None:
        payload = CategoryScore("c", true_negatives=1).to_dict()

        assert payload["precision"] is None
        assert payload["recall"] is None


class TestEvaluate:
    def test_aggregates_per_category_rather_than_one_total(self) -> None:
        cases = [
            case({"rule.a"}),
            GroundTruthCase(
                case_id="case-2",
                category="secrets",
                vulnerable=Path("v2.py"),
                fixed=None,
                expected_rules=frozenset({"rule.s"}),
            ),
        ]
        reports: dict[str, list[Finding]] = {
            "v.py": [make_finding("rule.a")],
            "f.py": [],
            "v2.py": [],
        }

        report = evaluate(cases, lambda path: reports[str(path)])

        assert set(report["per_category"]) == {"injection", "secrets"}
        assert report["per_category"]["injection"]["true_positives"] == 1
        assert report["per_category"]["secrets"]["false_negatives"] == 1
        assert report["cases"] == 2

    def test_a_broken_case_is_recorded_and_does_not_stop_the_run(self) -> None:
        def scan(path: Path) -> list[Finding]:
            if str(path) == "v.py":
                raise RuntimeError("engine exploded")
            return []

        report = evaluate([case({"rule.a"})], scan)

        assert report["details"][0]["error"] == "engine exploded"
        assert report["cases"] == 1

    def test_details_name_the_missed_rules_so_a_score_can_be_explained(self) -> None:
        report = evaluate([case({"rule.a", "rule.b"})], lambda _: [make_finding("rule.a")])

        assert report["details"][0]["missed_rules"] == ["rule.b"]

    def test_report_carries_the_corpus_limitation(self) -> None:
        report = evaluate([], lambda _: [])

        assert "not ground truth" in report["disclaimer"]


class TestRenderText:
    def test_undefined_metrics_are_labelled_not_shown_as_zero(self) -> None:
        report = evaluate(
            [
                GroundTruthCase(
                    case_id="c",
                    category="secrets",
                    vulnerable=Path("v.py"),
                    fixed=None,
                    expected_rules=frozenset(),
                )
            ],
            lambda _: [],
        )

        text = render_text(report)

        assert "undefined" in text
        assert "secrets" in text


class TestLoadCorpus:
    def test_loads_cases_and_resolves_paths_against_the_manifest(self, tmp_path: Path) -> None:
        (tmp_path / "v.py").write_text("x = 1\n", encoding="utf-8")
        (tmp_path / "f.py").write_text("x = 1\n", encoding="utf-8")
        manifest = tmp_path / "corpus.yaml"
        manifest.write_text(
            "cases:\n"
            "  - id: sqli\n"
            "    category: injection\n"
            "    vulnerable: v.py\n"
            "    fixed: f.py\n"
            "    expected_rules: [rule.a]\n"
            "    notes: parameterisation removes it\n",
            encoding="utf-8",
        )

        cases = load_corpus(manifest)

        assert len(cases) == 1
        assert cases[0].case_id == "sqli"
        assert cases[0].vulnerable == tmp_path / "v.py"
        assert cases[0].fixed == tmp_path / "f.py"
        assert cases[0].expected_rules == frozenset({"rule.a"})

    def test_missing_fixture_is_rejected_rather_than_scored(self, tmp_path: Path) -> None:
        manifest = tmp_path / "corpus.yaml"
        manifest.write_text(
            "cases:\n"
            "  - id: sqli\n"
            "    category: injection\n"
            "    vulnerable: absent.py\n"
            "    expected_rules: [rule.a]\n",
            encoding="utf-8",
        )

        with pytest.raises(ValueError, match=r"absent\.py"):
            load_corpus(manifest)

    def test_case_without_labels_is_rejected(self, tmp_path: Path) -> None:
        (tmp_path / "v.py").write_text("x = 1\n", encoding="utf-8")
        manifest = tmp_path / "corpus.yaml"
        manifest.write_text(
            "cases:\n  - id: sqli\n    category: injection\n    vulnerable: v.py\n",
            encoding="utf-8",
        )

        with pytest.raises(ValueError, match="expected_rules"):
            load_corpus(manifest)


class TestShippedCorpus:
    """The corpus that ships in the repository must actually be scoreable."""

    def test_manifest_loads_and_every_fixture_exists(self) -> None:
        corpus_path = (
            Path(__file__).resolve().parents[1] / "fixtures" / "evaluation" / "corpus.yaml"
        )
        cases = load_corpus(corpus_path)

        assert cases, "the shipped corpus must not be empty"
        for entry in cases:
            assert entry.vulnerable.exists(), entry.vulnerable
            if entry.fixed is not None:
                assert entry.fixed.exists(), entry.fixed
            assert entry.expected_rules, entry.case_id
