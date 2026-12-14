# Release readiness audit

A full pass over V1 Phase 0 → Phase 6 and the V2/V2.1 additions, asking one question:
**could a person who was given this repository install and use it, and does every
claim it makes hold up?** Every status below came from running something, in this
environment, on 2026-12-14.

Verdict: **the tool is release-ready as a *static and passive* assessment CLI.** It is
not a complete implementation of V2, and it does not claim to be. The list in §7 is the
honest boundary.

---

## 1. Phase-by-phase status

| Phase | Required | Status | Evidence |
| --- | --- | --- | --- |
| 0 Repository prep | git, `pyproject.toml`, `src/` layout, lint/format/test, CI matrix, licence, security policy, contributing | **DONE** | MIT `LICENSE`; CI on Ubuntu+Windows; `SECURITY.md`, `CONTRIBUTING.md`; ruff + pytest configured |
| 1 Foundation | skeleton, help/version/doctor, models, config+scope validation, policy gate, SQLite+migrations, JSON export, logging+redaction, tests | **DONE** | 40+ scope tests (host/scheme/port/path/exclusion/redirect/expiry/budget); persistence survives reopen; redacted logs and reports |
| 2 Source baseline | SAST, secrets, SCA, normalize, file+line | **DONE** | Semgrep 1.189.0, built-in secrets scanner, pip-audit 2.10.1; `NOT RUN` when absent; no secret in any output |
| 3 Web passive + DAST | passive checks, TLS, ZAP adapter, scope+budget, API inventory, auth workflow | **PARTIAL** | passive checks, TLS and ZAP verified (4 real alerts, redirect escape blocked); API inventory `NOT IMPLEMENTED`; authentication workflow `NOT IMPLEMENTED` |
| 4 Android static | archive safety, manifest, permissions, secrets, JADX/MobSF, source checks, Gradle deps | **PARTIAL** | binary-XML manifest parser verified against an `aapt2` APK (8 findings); archive traversal and decompression-bomb defences tested; source rules verified from a pip install; JADX `NOT IMPLEMENTED`; Gradle dependency analysis `NOT IMPLEMENTED` |
| 5 Runtime + business workflow | ADB, emulator, proxy, workflow definitions | **NOT STARTED** | `mobile runtime` exits 3; deferred by the user's explicit instruction |
| 6 Reporting/evaluation/release | HTML/PDF, comparison, SARIF, corpus+harness, packaging, release workflow, licences | **DONE except PDF and PyPI** | see §2–§5 |

## 2. Functional verification run for this audit

| Check | Command | Result |
| --- | --- | --- |
| Full suite | `pytest` | **1234 passed, 4 skipped**, exit 0 |
| Lint / format | `ruff check .`, `ruff format --check .` | clean |
| Wheel build | `python -m build` | wheel + sdist built |
| Published metadata | `twine check dist/*` | **PASSED** for both |
| Install into empty venv | `pip install dist/*.whl` | `securion --version` → `0.2.0` |
| Module entry point | `python -m securion --version` | works |
| Real SAST from that install | `code scan --adapters semgrep` | 3 findings, clean rule ids, exit 1 |
| Real Android source from that install | `mobile source` | 13 findings, accurate lines |
| Missing engine | `code scan --adapters semgrep` (no Semgrep) | exit **3**, run `NOT RUN`, reason recorded |
| Passive web | `scripts/verify_web_scan.py` | hardened 1 finding, lax 5, audit log 1 request |
| APK | `scripts/verify_android_scan.py` | 8 findings, `com.example.insecure`, targetSdk 28 |
| Evaluation corpus | `scripts/evaluate_corpus.py` | 12/12, per-category table |
| JSON stdout purity | `code scan --format json 2>/dev/null` | parses as JSON (logs go to stderr) |
| Doctor on a clean install | `securion doctor` | every engine listed, absent ones with a reason, none claimed available |
| Dependency audit (runtime closure) | `pip_audit --local` on the wheel install | **no advisories** |
| Clean install, declared deps only | wheel built `--no-deps`, installed alone | runs; exit codes correct |
| Process exit codes | `python -m securion …` subprocess, 8 cases | usage 2, not-implemented 3, success 0 |
| Dependency audit (dev environment) | `pip_audit` | 3 packages with advisories — all pulled by engines, see §6 |

## 3. Defects found and fixed during this audit

All six were real, and all six would have shipped:

1. **The console script discarded its exit code**, so every command exited `0`.
2. **`.gitignore` ignored the redaction module.** `evidence/` was unanchored and
   matched `src/securion/evidence/`; a clone could not `import securion`.
3. **Rule packs were outside the package**, so a wheel had none and SAST would report
   `NOT_RUN` on every installed machine.
4. **Rule ids depended on the install path**, so the fingerprint changed per machine.
5. **A missing engine exited 4 instead of 3**, sending users to debug rather than to
   install. The test that pinned 4 was corrected.
6. **`click` was an undeclared dependency**, so a clean install could not start.

Each has a regression test. (2)–(4) now have a CI job that builds the artifacts,
checks their contents, and runs the CLI from a clean install.

## 4. Release artifacts produced by this audit

- `scripts/license_inventory.py` + `docs/THIRD_PARTY_LICENSES.md` — generated from
  installed metadata: 13 runtime and 4 development packages, plus a separate table for
  the engines SecuriON invokes but does not bundle.
- `docs/ENGINE_SETUP_MATRIX.md` — per-engine source, prerequisite, tested version, and
  what absence looks like, with real output.
- `.github/workflows/release.yml` — on a `v*` tag: build, `twine check`, assert the tag
  matches `pyproject.toml`, assert the artifact contents, install and run in an empty
  environment, attach to the GitHub release.
- `.github/workflows/ci.yml` gains a `packaging` job and a `dependency-audit` job.

## 5. Things a later release needs (not blockers for this one)

- **PyPI publication.** The workflow and metadata are ready and verified locally
  (`twine check` passes, the wheel carries PEP 639 licence metadata, `securion-cli` was
  unclaimed). Claiming the name and configuring the trusted publisher is the owner's,
  as `docs/RELEASING.md` describes.
- **`pip install git+https://…`** — the sdist path is verified; the URL needs a public
  repository.

## 6. Dependency advisories, explained

`pip_audit` on the development environment reports advisories in `mcp`, `wcmatch` and
`tornado`. **None of them is a SecuriON dependency**: `mcp` and `wcmatch` arrive with
Semgrep, `tornado` with mitmproxy. A user who installs SecuriON and no engine has none
of the three — verified by auditing a clean wheel install, which returns no advisories.
This is recorded rather than silenced: a reviewer should be able to see why the dev
environment reports more than the shipped one.

## 6b. V2 additions completed after the first pass

| Item | Status | Evidence |
| --- | --- | --- |
| Release-binary installer with checksum verification | DONE | `engines/download.py`, `engines/binary.py`; HTTPS only, digest streamed, archive escape and link refusal, cleaned up on failure |
| PDF export | DONE | `reporting/pdf.py`; optional `[pdf]` extra, exit 3 with the install line when absent |
| V2 §5 provenance on every finding | DONE | `models/provenance.py`, `core/provenance.py`; stamped on the code, web, APK and Android-source paths |
| V2 §7 coverage table | DONE | `reporting/coverage.py`; one row per engine run, JSON and HTML from one document |
| V2.1 §3 engine detection | DONE | `engines/`; six engines, V2 status vocabulary, `engines list`/`info` |
| V2.1 §3 `setup --check` | DONE | read-only; exits 3 when something is missing |
| V2.1 §3 `setup <engine>` / `--all` | PARTIAL | pip engines only; release-binary engines report their official source |
| V2.1 §3 `update` | PARTIAL | updates SecuriON; no engine-update option, as §3 requires separate approval |
| V2.1 §6 setup registry | DONE | advisory JSON cache, revalidated on every detect, no credential field |
| V2.1 §9 consent and `--dry-run` | DONE | nothing runs without `--yes`; `--dry-run` prints the argv and stops |

| WEB-A checks | DONE | password over HTTP, CSRF token, cache control, cookie prefix, default-credential notice |
| WEB-D checks | PARTIAL | inline handlers against the CSP and sniffable JSON; runtime confirmation is not implemented |
| WEB-G checks | DONE | mixed content, directory listing, exposed config; 22 checks per response |
| MOB-D network security config | DONE | the file the manifest names is read and analysed |
| MOB-F deep links and providers | DONE | unverified links, custom schemes, `grantUriPermissions` pass-on |
| MOB-I dependency inventory | PARTIAL | Gradle files and version catalogs; no CVE matching, which needs an advisory lookup |

Still absent: every Phase 5 capability, CVE matching for Android dependencies, and a
runtime confirmation for XSS.

## 7. What is *not* implemented — do not describe it as working

- WEB-A authentication, WEB-B authorization/IDOR/BOLA, WEB-D runtime XSS, WEB-F API
  security (`api scan` exits 3), WEB-H business logic.
- WEB-E beyond static indicators; WEB-G CORS and HSTS.
- MOB-C/D/G runtime observation, MOB-E authentication flows, MOB-H mobile backend,
  MOB-I dependency inventory.
- Every Phase 5 capability: ADB, emulator, proxy, workflow definitions.
- Installing a release-binary engine (ZAP, MobSF, Gitleaks, OSV-Scanner, ADB). The
  downloader and its checksum verification are not written, so `setup <engine>` refuses
  those engines and prints their official source.
- Cross-engine correlation: provenance records sit side by side and nothing groups them.

`docs/V2_GAP_MATRIX.md` has the per-check detail. The general rule this project holds
to: a check is described as working only when a source file, a test and a real run
agree.
## 8. Second defect found by the process-level check (after §3 was written)

**The console script discarded its exit code.** `cli.main()` called
`app(standalone_mode=False)` and ignored the returned value. Under that mode Click
*returns* the exit code — including `2` for a usage error — instead of exiting, so every
invocation returned `0`. `securion api scan` printed `NOT IMPLEMENTED` and exited **0**;
so did `mobile runtime` and a missing required option. A CI pipeline would have read
success.

This was invisible to every existing test: `typer.testing.CliRunner` reads the exit
code out of the exception Typer raises and never calls `cli.main`. It took running the
installed program and checking `$?`.

Fixed by running Click in `standalone_mode=True` (so Click's own exit semantics apply)
and mapping anything that still escapes to the documented codes, with an unexpected
error becoming 6 rather than 1. `tests/integration/test_cli_process.py` now runs the
module as a subprocess and asserts the real process codes: usage error 2, NOT
IMPLEMENTED 3, success 0, and JSON on stdout staying parseable.

Lesson for the release: **test the program the user runs, not only the function it
calls.** Three of the four packaging defects and this one share that cause.

## 9. Third defect from the process-level check: an undeclared dependency

`securion.cli` imports `click` to read Click's exception exit codes. `click` was not
declared: it arrived only because `typer` depends on it. A wheel installed with its
declared dependencies alone failed to start:

```
ModuleNotFoundError: No module named 'click'
```

This was masked for the whole project because the development environment always has
`click` (typer pulls it in) and the editable install sees it too. `click>=8.1` is now a
declared dependency, and a test walks every top-level import in `src/securion/` and
fails when one is neither stdlib nor declared in `pyproject.toml`.

Verified after the fix: a wheel built with `--no-deps` and installed alone runs
`securion --version` and returns exit `3` for `api scan`.

## 10. The pattern behind all five defects

Every defect this audit found shares one cause: **the tests exercised the source tree,
not the program a user receives.** An editable checkout has `rules/`, has every file
`.gitignore` hides, has every transitive dependency, and `CliRunner` never calls the
`main()` wrapper that sets the exit code.

The fix is structural, not a promise: `tests/integration/test_cli_process.py` runs the
module as a subprocess and asserts real exit codes; the `packaging` CI job builds the
artifacts, checks their contents, and runs the CLI from an empty environment; the
`dependency-audit` job audits a clean wheel install. Each of the five defects would now
fail one of those.
