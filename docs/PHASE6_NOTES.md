# Phase 6 — Reporting, evaluation, and release: implementation notes

Status: **complete except Phase 5**. Implemented: SARIF, PDF and JSON/HTML export, the
evaluation harness with a labelled corpus, scan comparison, verified wheel/sdist
packaging, the engine manager with consent-gated installation, and the V2 provenance and
coverage work. Phase 5 (Android runtime, ADB) is deferred at the user's instruction.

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
| `pip wheel .` | Builds `securion_cli-0.2.0-py3-none-any.whl` |
| Wheel contains both rule packs | `securion/rules/{python,android}/security.yaml` present |
| Wheel contains `securion.evidence` | present (previously absent — `.gitignore`) |
| `pip install <wheel>` in an empty venv | `securion --version` → `securion 0.2.0` |
| `python -m securion --version` | same |
| `pip install <sdist>` in an empty venv | same; the sdist is what pip builds from `git+https://` |
| Real scan from the installed wheel | 3 findings, clean rule ids |
| Real Android source scan from the installed wheel | 13 findings, accurate lines |

Not verified: `pip install git+https://…` against a public URL. The sdist path is the
same code, but the URL itself needs a repository the user controls. That is recorded as
`BLOCKED` in `docs/V2_GAP_MATRIX.md`, not assumed to work.

## 7. The remaining release items (added 2026-12-14)

### Release-binary installation

`securion setup <engine> --from-url <https URL> --checksum <digest> --yes`.

V2.1 §5 forbids guessing a release asset, a version or a checksum, so none is guessed:
the user supplies the URL and the digest, taken from the project's official release page.
What SecuriON adds is the part that is easy to get wrong — HTTPS only, streamed with a
size cap, hashed while streaming, moved into place only after the digest matches, and
nothing left behind on failure, including the directory. The archive is refused if it
escapes its destination, contains a link, or expands beyond a limit. Success is confirmed
by detecting the engine again rather than trusting an exit code.

Verified against a real GitHub release: the transfer completed and a deliberately wrong
checksum was detected, exit 4, with no file or directory left.

### PDF export

`--format pdf`, rendered from the same persisted `ScanResult`. An optional `[pdf]` extra,
because `fpdf2` brings Pillow and fonttools and a user who wants HTML should not carry
them. Without the extra the command exits 3 and prints the install line.

`fpdf2` is LGPL-3.0-only — the only non-permissive dependency in the tree. Imported as a
library, unmodified, so LGPL does not reach SecuriON's own code; recorded in
`docs/THIRD_PARTY_LICENSES.md` with what it means for a distributor and why the extra is
optional.

### PyPI

Trusted Publishing (OIDC), so no token is stored. `pyproject.toml` moved to PEP 639
(`license = "MIT"` + `license-files`), `twine check` passes, and the homepage placeholder
was corrected — it had been `github.com/example/securion`, a URL that does not exist,
which a PyPI page would have shipped as a broken link. `securion-cli` was unclaimed when
this was written. The one-time publisher setup is the owner's, in `docs/RELEASING.md`.

### Web checks

Ten more passive checks: six for WEB-A, two for WEB-D, four for WEB-G. A web scan now
runs 22 checks per response instead of 12.

Every check states a precondition and stays silent when it does not hold. The tests fix
both directions for each one, because a check that fires on a compliant response costs
more than a missing one: it teaches the operator to stop reading. Three cases pin the
silence deliberately — mixed content on a plain-HTTP page, a CSRF hint on a GET form, and
a sniffable-JSON warning beside a `nosniff` header.

WEB-A authentication *flows*, WEB-F API security and WEB-H business
logic remain `NOT_RUN` with a reason. WEB-B is PARTIAL: the object and function level
part, which needs only two supplied identities, is implemented. They need authorised test accounts and workflow
scenarios, and none of them is faked.

### Android checks

- **MOB-D**: the `network_security_config.xml` the manifest names is now read. It was
  referenced and never opened, so an app with `usesCleartextTraffic="false"` pointing at
  a config permitting cleartext was reported as though the manifest decided. The XML
  comes from an untrusted artifact and is parsed defensively; tests pin an external-entity
  read and a billion-laughs bomb as refused.
- **MOB-F**: unverified deep links (no `android:autoVerify`), custom schemes, and
  `grantUriPermissions` pass-on. A launcher activity is not flagged for being exported.
- **MOB-I**: a Gradle dependency inventory from every build file and version catalog,
  reporting dynamic versions, snapshots, cleartext repositories and shut-down ones. No
  CVE matching: that needs an advisory lookup and consent, and the inventory is its input.

Two bugs the tests caught: a guard meant to skip the word "repositories" also skipped
`repositories { jcenter() }`, and Gradle findings initially lost the build file they came
from.
