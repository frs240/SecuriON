# Phase 6 — Reporting, evaluation, and release: implementation notes

Status: **in progress**. Implemented so far: SARIF export, the evaluation harness with
a labelled corpus, scan comparison, and verified wheel/sdist packaging. Not yet started:
PDF reports, a PyPI test release, and the GitHub release workflow.

Everything below was executed in this environment, on Windows 11 with Python 3.14.3.
Nothing here is a projection.

## 1. SARIF export

`securion report export SCAN_ID --format sarif` writes `report.sarif` from the stored
scan. No second scan runs.

- SARIF **2.1.0**, schema URL declared.
- One `reportingDescriptor` per distinct rule id, sorted, with `helpUri` only when a
  reference is actually recorded.
- Severity maps to SARIF `level`: `critical`/`high` → `error`, `medium` → `warning`,
  `low`/`informational` → `note`, `unknown` → `none`. An unranked severity is not
  dressed up as an error.
- Locations use `uriBaseId: "%SRCROOT%"` so a consumer can resolve the file relative
  to the scanned tree. `region` appears only when a line number exists; a finding
  without one produces a location with no region rather than `startLine: 1`, which
  would point at whatever happens to be on line 1.
- `endLine` is omitted when it equals `startLine`, `endColumn` when it equals
  `startColumn`: SARIF defines both as defaulting to the start values, so emitting
  them is noise.

A `<script>` in a finding title stays verbatim in the document. SARIF is JSON and its
consumer is a parser, not a browser; escaping it here would corrupt the title. The
exposure that matters is the HTML report, which escapes it.

Verified end to end: a real `securion code scan --checks secrets` over the fixtures,
then `report export --format sarif`, produced a document with one rule and one result,
`error securion.secret.github-token config.py:1`.

Tests: `tests/unit/test_sarif.py` (22), `tests/integration/test_reporting_pipeline.py`
(6, for SARIF export and document validity).

## 2. Evaluation harness

`src/securion/evaluation.py`. The blueprint's constraints are the design:

- Ground truth is a **hand label**, read from the fixture. It is never the scanner's
  own output: a scanner checked against itself measures nothing.
- Every case is a **vulnerable/fixed pair**. Scoring only the vulnerable tree would
  reward a rule that fires on everything. A rule that fires on the fixed tree is
  counted as a false positive.
- Metrics are **per category**, with `None` — printed as `undefined` — wherever a
  denominator is zero. Reporting 0% recall for a category with no vulnerable case
  would be a fabricated measurement, and reporting 100% for an empty corpus would be
  worse.
- The report carries its own limitation next to the numbers.

Matching is by rule id, which is the portion of the "define the matching rule before
evaluating" requirement that a scanner can actually support. A finding with no rule id
is ignored, not counted as a match.

### Corpus

`tests/fixtures/evaluation/corpus.yaml`, with fixtures under
`tests/fixtures/evaluation/cases/<name>/{vulnerable,fixed}/`. Twelve cases:

| category | cases |
| --- | --- |
| injection | SQL injection, command injection |
| insecure_deserialization | pickle |
| insecure_cryptography | MD5, `random` for a token |
| insecure_configuration | `verify=False`, Flask `debug=True` |
| path_traversal | request filename joined onto a base directory |
| xss | `Markup()` around request text |
| secrets | GitHub token, PEM private key, hardcoded password |

The private-key case carries a PEM header with placeholder body lines and the token
case a synthetic string of the right shape. Neither is valid anywhere; both exist so
the *shape* is detectable without committing a working credential.

`load_corpus` refuses a case whose fixture is missing or which declares no expected
rule. A typo in the manifest would otherwise be indistinguishable from a detection
failure.

### Result

```
$ python scripts/evaluate_corpus.py
Cases evaluated: 12

category                     cases  TP  FP  FN precision  recall     F1
-----------------------------------------------------------------------
injection                        2   2   0   0      1.00    1.00   1.00
insecure_configuration           2   2   0   0      1.00    1.00   1.00
insecure_cryptography            2   2   0   0      1.00    1.00   1.00
insecure_deserialization         1   1   0   0      1.00    1.00   1.00
path_traversal                   1   1   0   0      1.00    1.00   1.00
secrets                          3   3   0   0      1.00    1.00   1.00
xss                              1   1   0   0      1.00    1.00   1.00
```

**These are not accuracy claims.** Twelve hand-written pairs chosen to exercise rules
that ship in this repository are about as easy a corpus as a scanner can face, and a
perfect score on it says only that the rules fire on the cases written for them. The
blueprint is explicit that a small hand-picked fixture set does not support a
"100% accurate" claim, and nothing here should be read as one. A corpus worth
publishing numbers from needs third-party benchmarks with per-category confusion
matrices and a discussion of why tools differ.

### The corpus found a real bug on its first run

`secret-hardcoded-credential` was missed: `DATABASE_PASSWORD = "..."` did not match the
generic-credential rule. The pattern anchored its keyword with `\b`, which cannot match
between `_` and `P` — both are word characters — so `PASSWORD = "..."` matched and
`DATABASE_PASSWORD = "..."` did not. The anchor is now a lookbehind that only rejects a
keyword continuing a longer word, so `secretive = "..."` still does not match.

That is the harness earning its place: the case was written by hand, failed, and the
failure was a real gap in the scanner rather than a mistake in the label.

## 3. Scan comparison

`securion report compare BASELINE CURRENT [--format table|json] [--out DIR]`.

Identity is the finding fingerprint, the same key deduplication uses, so "the same
issue" means one thing across the product.

- **New** findings exit `1`, so the command can gate a pipeline; no new findings exit
  `0`.
- **Resolved** means the fingerprint is gone from the current scan.
- **A moved line is a new fingerprint.** It appears as both resolved and new. This is
  honest but blunt: matching by rule id instead would hide a genuinely new instance of
  the same rule elsewhere in the file. Every comparison states this in its
  limitations rather than leaving the reader to work it out.
- **A baseline that did not finish is refused** (exit `2`). A failed or cancelled scan
  has unknown coverage, and comparing against it would present its missing findings as
  fixes.
- Engines that did not finish successfully are named with their status (`zap (partial)`,
  `semgrep (not_run)`). Their findings are absent or incomplete in the delta and can
  look resolved. `partial` is included deliberately: calling a half-finished run
  "did not run" would be the wrong warning, and omitting it would hide the gap.

`--out` writes `comparison.json` with the counts, the findings per section and the
limitations.

Tests: `tests/unit/test_comparison.py` (16), plus `TestReportCompare` (6) in
`tests/unit/test_cli.py`.

## 4. Not implemented

- **PDF reports.** The blueprint lists HTML/PDF; only HTML and JSON are shipped. The
  HTML report is self-contained and prints correctly, so a PDF is a printing step
  rather than a report format, and adding a rendering dependency for it buys nothing
  a browser's print-to-PDF does not already do. Should a PDF be required, the same
  persisted `ScanResult` feeds it — no new scan.
- **A PyPI test release**, the GitHub release workflow, and the third-party licence
  inventory (`pip-licenses` output committed to `docs/`). Packaging itself is now
  verified (section 6): a wheel and an sdist both install and run in an empty
  environment.
- **Installation testing on Linux.** Only Windows 11 has been exercised here.

## 5. Command reference added this phase

| command | purpose |
| --- | --- |
| `securion report export SCAN_ID --format sarif` | SARIF 2.1.0 for code scanning |
| `securion report compare BASELINE CURRENT` | Delta between two stored scans (exit 1 when new) |
| `python scripts/evaluate_corpus.py [--json PATH]` | Score the corpus with the real engines |

## 6. Release-readiness check (added after the V2 audit)

Building and installing the package, rather than only running tests from the source
tree, exposed three faults that no test caught (see `docs/V1_IMPLEMENTATION_AUDIT.md`
§2). What the check now covers:

| Step | Result |
| --- | --- |
| `pip wheel .` | Builds `securion_cli-0.1.0-py3-none-any.whl` |
| Wheel contains both rule packs | `securion/rules/{python,android}/security.yaml` present |
| Wheel contains `securion.evidence` | present (previously absent — `.gitignore`) |
| `pip install <wheel>` in an empty venv | `securion --version` → `securion 0.1.0` |
| `python -m securion --version` | same |
| `pip install <sdist>` in an empty venv | same; the sdist is what pip builds from `git+https://` |
| Real scan from the installed wheel | 3 findings, clean rule ids |
| Real Android source scan from the installed wheel | 13 findings, accurate lines |

Not verified: `pip install git+https://…` against a public URL. The sdist path is the
same code, but the URL itself needs a repository the user controls. That is recorded as
`BLOCKED` in `docs/V2_GAP_MATRIX.md`, not assumed to work.
