"""The evaluation corpus must contain values the scanner can actually find.

Fixing the push-protection rejection by splitting the literals broke the corpus: the
secret scanner reads *source text*, so `"ghp_" + "0000…"` is not a token to it. CI
reported recall 0.33 for `secrets` and two cases missed, which is the harness working
correctly on a corpus that no longer contained what it claimed.

Both properties are needed at once:

- the file in git must not contain a credential-shaped literal, or the push is rejected;
- the file that is scanned must contain one, or nothing is detected.

So the fixture holds a marker and the harness materialises the value into a temporary
copy before scanning. Neither side sees the other's constraint.
"""

from __future__ import annotations

from pathlib import Path

from securion.evaluation import expand_markers, load_corpus

CORPUS = Path(__file__).resolve().parents[1] / "fixtures" / "evaluation" / "corpus.yaml"
CASES = CORPUS.parent / "cases"

MARKERS = ("@@github-token@@", "@@private-key@@", "@@hardcoded-credential@@")


class TestMarkersInFixtures:
    def test_the_fixtures_use_markers(self) -> None:
        """Without a marker there is nothing to expand, and nothing to detect."""
        marked = [
            path
            for path in CASES.rglob("*.py")
            if any(marker in path.read_text(encoding="utf-8") for marker in MARKERS)
        ]

        assert marked, "no fixture carries a marker for the harness to expand"

    def test_no_fixture_contains_a_complete_credential_literal(self) -> None:
        """The other half: a literal here would be rejected by push protection."""
        import re

        pattern = re.compile(r"ghp_[A-Za-z0-9]{36,}|-----BEGIN [A-Z ]*PRIVATE KEY-----")
        offenders = [
            path for path in CASES.rglob("*.py") if pattern.search(path.read_text(encoding="utf-8"))
        ]

        assert not offenders, f"literal credential in {offenders}"


class TestExpansion:
    def test_every_marker_expands_to_a_real_shaped_value(self, tmp_path: Path) -> None:
        target = tmp_path / "config.py"
        target.write_text("TOKEN = '@@github-token@@'\n", encoding="utf-8")

        expanded = expand_markers(tmp_path)

        text = (expanded / "config.py").read_text(encoding="utf-8")
        assert "@@github-token@@" not in text
        assert "ghp_" in text

    def test_the_expanded_value_matches_the_detector(self, tmp_path: Path) -> None:
        """The point of expanding at all: the scanner must recognise it."""
        from securion.adapters.secrets import SecretsAdapter, SecretsRequest

        (tmp_path / "config.py").write_text("TOKEN = '@@github-token@@'\n", encoding="utf-8")
        expanded = expand_markers(tmp_path)

        findings = SecretsAdapter().execute(SecretsRequest(path=expanded)).findings

        assert [f.source_rule_id for f in findings] == ["securion.secret.github-token"]

    def test_a_private_key_marker_expands_to_a_pem_block(self, tmp_path: Path) -> None:
        from securion.adapters.secrets import SecretsAdapter, SecretsRequest

        (tmp_path / "keys.py").write_text("KEY = '@@private-key@@'\n", encoding="utf-8")
        expanded = expand_markers(tmp_path)

        findings = SecretsAdapter().execute(SecretsRequest(path=expanded)).findings

        assert [f.source_rule_id for f in findings] == ["securion.secret.private-key"]

    def test_expansion_leaves_the_original_tree_untouched(self, tmp_path: Path) -> None:
        """The corpus is input; it must not be modified in place."""
        (tmp_path / "config.py").write_text("TOKEN = '@@github-token@@'\n", encoding="utf-8")
        before = (tmp_path / "config.py").read_text(encoding="utf-8")

        expand_markers(tmp_path)

        assert (tmp_path / "config.py").read_text(encoding="utf-8") == before

    def test_a_tree_without_markers_is_still_returned(self, tmp_path: Path) -> None:
        (tmp_path / "plain.py").write_text("x = 1\n", encoding="utf-8")

        expanded = expand_markers(tmp_path)

        assert (expanded / "plain.py").is_file()

    def test_binary_files_are_copied_not_decoded(self, tmp_path: Path) -> None:
        """A corpus may hold an APK or an image; expansion must not corrupt it."""
        (tmp_path / "blob.bin").write_bytes(b"\x00\x01\xff\xfe")

        expanded = expand_markers(tmp_path)

        assert (expanded / "blob.bin").read_bytes() == b"\x00\x01\xff\xfe"


class TestCorpusStillScores:
    def test_every_secret_case_has_a_marker(self) -> None:
        """A secret case whose fixture carries no marker can never be detected."""
        cases = load_corpus(CORPUS)
        secret_cases = [case for case in cases if case.category == "secrets"]

        assert secret_cases
        for case in secret_cases:
            text = "".join(
                path.read_text(encoding="utf-8")
                for path in case.vulnerable.rglob("*")
                if path.is_file()
            )
            assert any(marker in text for marker in MARKERS), case.case_id
