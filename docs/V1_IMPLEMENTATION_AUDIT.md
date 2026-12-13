# V1 implementation audit (V2 Phase A)

Required by `V2_MASTER_PROMPT_ID.md` Phase A and `V2_1_MASTER_PROMPT_ID.md` before any
V2 work. Every status below comes from reading the code and running it in this
environment, not from the documentation. Documentation is a specification; it is not
evidence.

Environment: Windows 11, Python 3.14.3, `.venv` at the repository root. Commands and
results are given exactly as run.

## 1. Distribution and packaging

| Item | Status | Evidence |
| --- | --- | --- |
| `pyproject.toml` metadata | IMPLEMENTED_AND_TESTED | Valid hatchling build; `pip wheel` succeeds |
| Console entry point | IMPLEMENTED_AND_TESTED | `[project.scripts] securion = "securion.main:app"`; `securion --version` → `securion 0.2.0` after a clean-venv wheel install |
| Wheel installs and imports | IMPLEMENTED_AND_TESTED | See §2 — this was **broken** and is now fixed |
| `python -m securion` | IMPLEMENTED_AND_TESTED | `src/securion/__main__.py`; `python -m securion --version` → `securion 0.2.0` |
| `pip install git+https://…` | BLOCKED | Needs a public repository URL. The sdist pip builds from that URL was installed in an empty venv and works (§2) |
| README: git install / upgrade / uninstall | IMPLEMENTED_AND_TESTED | README has the `git+https://` line, `--upgrade --force-reinstall` and `pip uninstall securion-cli` |
| README: supported OS/Python matrix | PARTIAL | explicit table for Python 3.11–3.13 and Windows/Linux; Linux is CI-configured, not verified here, and macOS is stated as unsupported |

### 2. The packaging defect this audit found

Three faults between them made every installation path except an editable checkout
unusable. All three were real and all three are fixed:

1. **`.gitignore` `evidence/` was unanchored.** It matched `src/securion/evidence/`, so
   the redaction module was never committed. A clone had no `securion.evidence`, and
   `import securion` failed outright:
   `ModuleNotFoundError: No module named 'securion.evidence'`. Verified by cloning the
   repository into a clean directory and running the installed console script.
2. **The Semgrep rule packs lived outside the package** (`rules/` at the repository
   root, resolved as `Path(__file__).parents[3] / "rules"`). A wheel contains only the
   package directory, so an installed SecuriON had no rule pack at all: SAST would have
   returned `NOT_RUN` with "rule pack not found" on every machine that installed from a
   wheel. The packs now live in `src/securion/rules/` and are located with
   `importlib.resources`.

A third fault followed from (2): Semgrep prefixes `check_id` with the `--config` path,
and `_strip_config_prefix` dropped only the *first* `securion.` occurrence. With the pack
inside the package, Semgrep reported
`securion.rules.python.securion.python.sql-injection.string-concat`, so the stored rule
id — and therefore the fingerprint — was machine-dependent. It now takes the text after
the last `securion.`, which is correct for a checkout, a site-packages install and a
Windows path.

Verification after the fixes, in a fresh venv with only the wheel and Semgrep installed:

```
$ securion code scan --path /tmp/sasttest --data-dir /tmp/sasttest-data --format json
findings: 3
  securion.python.sql-injection.string-concat src/app.py:22
  securion.python.command-injection.shell-true src/app.py:14
  securion.python.sql-injection.string-concat src/app.py:9

$ securion mobile source --path /tmp/androidtest --data-dir /tmp/android-data --format json
findings: 13   (Java and Kotlin, with accurate line numbers)
```

None of this was visible before because every test ran against an editable install from
the source tree, where `rules/` and an unignored `evidence/` are both present.

## 3. Engines (the six V2 names)

| Engine | V2 role | Status | Evidence |
| --- | --- | --- | --- |
| Semgrep | SAST | IMPLEMENTED_AND_TESTED | `adapters/semgrep.py`; verified against 1.189.0, 3 findings on the vulnerable fixture, 0 on the fixed one |
| OWASP ZAP | Web DAST | IMPLEMENTED_AND_TESTED (passive only) | `adapters/zap.py`; verified against 2.17.1 with 4 real alerts. Active scanning is not implemented by design |
| MobSF | Mobile analysis | IMPLEMENTED_NOT_FULLY_TESTED | `adapters/mobsf.py` parses the real 4.7.1 report shape; no MobSF instance is running here, so its engine tests skip. Never claimed as verified |
| Gitleaks | Secret detection | **SUBSTITUTED** (ADR-016) | SecuriON's own scanner (`adapters/secrets.py`), 8 rule patterns, redaction at the source. Not a Gitleaks adapter |
| OSV-Scanner | Dependency analysis | **SUBSTITUTED** (ADR-017) | `adapters/pip_audit.py`, behind a consent gate. Python-only where OSV-Scanner is multi-ecosystem |
| ADB | Device bridge | NOT_IMPLEMENTED | `mobile runtime` exits 3 with `NOT IMPLEMENTED`. The user explicitly deferred this ("untuk yang adb/runtime skip aja dulu") |

`securion doctor` enumerates every shipped adapter from the registry, so the list cannot
drift from reality. It reports an absent engine as `NOT AVAILABLE` with the reason, never
as a passing check.

The two substitutions are recorded decisions with ADRs, not oversights: both replace a
second process with logic SecuriON already needs, and the secrets case improves redaction
by removing the possibility of a secret reaching a raw artifact. Neither is claimed to be
the V2 name.

## 4. CLI contract

| Command | Status |
| --- | --- |
| `securion` (interactive menu) | IMPLEMENTED_AND_TESTED — exactly three entries, pinned by `TestInteractiveMenu` |
| `securion doctor` | IMPLEMENTED_AND_TESTED |
| `securion --help` / `--version` | IMPLEMENTED_AND_TESTED |
| `securion config validate` | IMPLEMENTED_AND_TESTED |
| `securion scope validate` | IMPLEMENTED_AND_TESTED |
| `securion code scan` | IMPLEMENTED_AND_TESTED |
| `securion web scan` | IMPLEMENTED_AND_TESTED (passive) |
| `securion mobile scan` / `mobile source` | IMPLEMENTED_AND_TESTED |
| `securion mobile runtime` | NOT_IMPLEMENTED (exit 3, deferred) |
| `securion scan list` | IMPLEMENTED_AND_TESTED |
| `securion report show` / `export` / `compare` | IMPLEMENTED_AND_TESTED |
| `securion setup` | NOT_IMPLEMENTED (V2.1) |
| `securion setup --all` / `--check` / `<engine>` | NOT_IMPLEMENTED (V2.1) |
| `securion update` | NOT_IMPLEMENTED (V2.1) |
| `securion engines list` / `info` | NOT_IMPLEMENTED (V2.1) |
| `securion api scan` | NOT_IMPLEMENTED (exit 3) |

## 5. Finding model and provenance (V2 Phase E)

| Requirement | Status | Evidence |
| --- | --- | --- |
| `source_rule_id`, `source_tool_version`, `source_adapter` | IMPLEMENTED_AND_TESTED | `models/finding.py`, exported in JSON and SARIF |
| Source locations with relative path and line range | IMPLEMENTED_AND_TESTED | `CodeLocation`; a test proves no location is ever fabricated |
| Original engine severity (as well as normalised) | NOT_IMPLEMENTED | `Finding` keeps one normalised `severity`; the engine's own label is not retained |
| `source_method` (SAST/DAST/SCA/…) | NOT_IMPLEMENTED | not a field |
| `source_artifact` per finding | NOT_IMPLEMENTED | artifacts are recorded on the `ToolRun`, not linked back to findings |
| `scan_profile`, `observed_at` on the finding | PARTIAL | both exist on the `Scan`, not per finding |
| Multiple provenance records per finding | NOT_IMPLEMENTED | no aggregation; see §6 |
| Original engine confidence alongside normalised | NOT_IMPLEMENTED | one `confidence` field |
| Validation status vocabulary | PARTIAL | `confirmed/potential/needs_review/rejected`, which overlaps but does not match V2's `unverified/reviewed/validated/false_positive/inconclusive` |

So V2's `provenance` object is **not** implemented. The identity fields exist; the
method, artifact linkage, profile and per-finding timestamp do not.

## 6. Duplicate handling and correlation (V2 §6)

NOT_IMPLEMENTED. Deduplication exists but is narrower than V2 asks: the secrets adapter
collapses repeated matches of one rule on one line, and findings carry a deterministic
fingerprint used for comparison. There is no cross-engine correlation, no canonical
finding group, and no record of which engines independently reported an issue. The
fingerprint deliberately excludes evidence, timestamps and severity
(ADR-010), so it is a dedup key, not a correlation mechanism.

## 7. Coverage accounting (V2 §7)

| Requirement | Status | Evidence |
| --- | --- | --- |
| Per-check status from the six-value vocabulary | PARTIAL | `ExecutionStatus` has exactly the six values and is persisted per finding; per-*check* accounting does not exist, because there is no check registry — adapters are the unit |
| Test execution counts in terminal and JSON | IMPLEMENTED_AND_TESTED | `ScanSummary.tests_executed/not_run/unsupported/errored`, asserted for parity |
| Coverage table with check ID, category, status, engine, reason, evidence reference | NOT_IMPLEMENTED | absent from all three renderers |
| A category is not summarised as PASS when some checks did not run | IMPLEMENTED_AND_TESTED | scan status is derived from what actually ran; all-`NOT_RUN` yields `failed` |

## 8. Test and CI state

- 1074 tests pass, 4 skip (the MobSF and ADB engine tests, whose engines are absent).
- Engine tests are marked and run in a separate CI job with Semgrep and pip-audit
  installed; the main job passes with no engine present.
- CI runs on `ubuntu-latest` and `windows-latest`, Python 3.11–3.13.
- A `packaging` job builds a wheel and an sdist, asserts both contain the rule packs
  and the redaction module, then installs the wheel into an empty environment and runs
  the CLI there. That job exists because tests from the source tree could not see the
  three packaging faults in §2.
- The suite has never been run on Linux in this environment. CI is configured for it;
  that is a configuration claim, not a verified result.

## 9. Exit-code contract fix

Exit code 4 (`ENGINE_ERROR`) was returned when nothing ran because an engine was
missing. The contract reserves 3 (`MISSING_DEPENDENCY`) for that and 4 for an engine
that ran and failed. A user told "engine error" looks for a bug; told "missing
dependency" they install it. `_scan_exit_code` now derives the code from the tool runs:
findings → 1, completed → 0, cancelled → 5, every run `NOT_RUN` → 3, anything else → 4.
The test that pinned 4 was corrected rather than worked around, and the fix is verified
against a fresh install: a scan with Semgrep absent exits 3 and records
`semgrep not_run`.

## 10. Known gaps carried into V2

1. `securion setup`, `securion update`, `securion engines list|info` do not exist.
2. No setup registry, no consent-based installer, no download or verification code.
3. V2's `provenance` object is not modelled.
4. No coverage table in any report.
5. No cross-engine correlation.
6. No GitHub release workflow, no PyPI test release, no committed third-party licence
   inventory.
7. ADB is absent by the user's explicit decision.
8. Android runtime capability (MOB-C, MOB-D, MOB-G) is absent.
9. WEB-A, WEB-B, WEB-D…WEB-H are largely unimplemented; see the gap matrix.
10. `pip install git+https://…` is unverified: the sdist path works, but there is no
    public URL to exercise the full command.
