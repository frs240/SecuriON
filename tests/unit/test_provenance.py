"""Finding provenance (V2_TEST_COVERAGE_AND_ENGINE_INTEGRATION.md §5).

Every finding must say where it came from: which engine, which rule, which method,
which artifact, and when it was observed. The identity fields already existed; the
method, artifact link, profile and timestamp did not.

The rules this model keeps:

- An engine's own severity is preserved next to the normalised one. Normalisation
  loses information, and a reviewer comparing tools needs the original label.
- `source_artifact` points at the raw engine output that produced the finding, so a
  reviewer can inspect it rather than trust the summary.
- Nothing here is invented. A field the engine did not supply stays `None` rather than
  being filled with a plausible guess.
"""

from __future__ import annotations

from datetime import UTC, datetime

import pytest

from securion.models import Finding, Severity
from securion.models.provenance import FindingMethod, Provenance


class TestProvenanceModel:
    def test_every_field_v2_asks_for_can_be_recorded(self) -> None:
        provenance = Provenance(
            source_engine="OWASP ZAP",
            source_engine_version="2.17.1",
            source_rule_id="10038",
            source_rule_name="Content Security Policy Header Not Set",
            source_finding_id="alert-42",
            source_artifact="raw/zap/zap-alerts.json",
            source_method=FindingMethod.DAST,
            source_target="http://127.0.0.1:8000/",
            scan_profile="passive",
            observed_at=datetime(2026, 12, 14, tzinfo=UTC),
            engine_severity="Medium",
            engine_confidence="High",
        )

        payload = provenance.to_dict()
        assert payload["source_engine"] == "OWASP ZAP"
        assert payload["source_method"] == "dast"
        assert payload["source_artifact"] == "raw/zap/zap-alerts.json"
        assert payload["engine_severity"] == "Medium"

    def test_a_missing_field_stays_none_rather_than_guessing(self) -> None:
        """pip-audit publishes no severity; the field must not be invented."""
        payload = Provenance(source_engine="pip-audit", source_method=FindingMethod.SCA).to_dict()
        assert payload["engine_severity"] is None
        assert payload["source_artifact"] is None

    def test_observed_at_must_be_timezone_aware(self) -> None:
        with pytest.raises(ValueError):
            Provenance(observed_at=datetime(2026, 12, 14))

    def test_native_checks_use_a_stable_internal_identifier(self) -> None:
        provenance = Provenance(source_engine="SecuriON", source_rule_id="securion.web.hsts")
        assert provenance.is_native


class TestFindingCarriesProvenance:
    def test_finding_exposes_provenance_as_a_list(self) -> None:
        """V2 §5: an aggregated finding keeps every source, not one chosen arbitrarily."""
        finding = Finding(
            title="t",
            category="injection",
            asset_id="app.py",
            provenance=[
                Provenance(source_engine="Semgrep", source_method=FindingMethod.SAST),
                Provenance(source_engine="SecuriON", source_method=FindingMethod.SAST),
            ],
        )

        assert [p.source_engine for p in finding.provenance] == ["Semgrep", "SecuriON"]

    def test_original_severity_sits_beside_the_normalised_one(self) -> None:
        finding = Finding(
            title="t",
            category="injection",
            asset_id="app.py",
            severity=Severity.HIGH,
            provenance=[
                Provenance(
                    source_engine="Semgrep",
                    source_method=FindingMethod.SAST,
                    engine_severity="ERROR",
                )
            ],
        )

        assert finding.severity is Severity.HIGH
        assert finding.provenance[0].engine_severity == "ERROR"

    def test_provenance_does_not_change_the_fingerprint(self) -> None:
        """Identity is the rule and the location; provenance is metadata about it.

        If provenance entered the fingerprint, re-running with a newer engine version
        would report the same issue as new.
        """
        base = {"title": "t", "category": "injection", "asset_id": "app.py"}
        without = Finding(**base)
        with_provenance = Finding(
            **base,
            provenance=[Provenance(source_engine="Semgrep", source_engine_version="1.189.0")],
        )

        assert without.fingerprint == with_provenance.fingerprint

    def test_rule_name_and_artifact_survive_a_json_round_trip(self) -> None:
        finding = Finding(
            title="t",
            category="injection",
            asset_id="app.py",
            provenance=[
                Provenance(
                    source_engine="Semgrep",
                    source_rule_name="SQL injection",
                    source_artifact="raw/semgrep/out.json",
                    source_method=FindingMethod.SAST,
                )
            ],
        )

        restored = Finding(**finding.model_dump(mode="json"))
        provenance = restored.provenance[0]
        assert provenance.source_rule_name == "SQL injection"
        assert provenance.source_artifact == "raw/semgrep/out.json"
        assert provenance.source_method is FindingMethod.SAST

    def test_method_is_a_closed_vocabulary(self) -> None:
        assert {m.value for m in FindingMethod} == {
            "sast",
            "dast",
            "sca",
            "secret_scan",
            "configuration_review",
            "runtime",
            "manual_assisted",
        }
