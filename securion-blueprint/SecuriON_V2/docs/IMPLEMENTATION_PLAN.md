# Implementation Plan

## Delivery strategy

Build a reliable foundation before adding scanner integrations. Every phase must finish with tests, docs, and a demonstrated end-to-end workflow. AI agents should not skip ahead.

## Phase 0 — Repository preparation
Deliverables:
- Git repository initialized.
- Python version policy and `pyproject.toml`.
- `src/` package layout.
- Ruff (lint/format), pytest, optional mypy/pyright.
- CI matrix for Windows and Ubuntu.
- License and third-party dependency policy.
- Security policy and contribution guide.

Acceptance:
- Clean checkout installs in a virtual environment.
- CI runs lint and unit tests on both OSes.
- No secrets committed.

## Phase 1 — Foundation (current scope)
Tasks:
1. Create package skeleton and Typer application.
2. Implement `--help`, `--version`, and `doctor`.
3. Define Pydantic (or dataclass + explicit validation) models for Scan, Finding, Evidence, Scope, ToolRun.
4. Implement YAML configuration validation.
5. Implement scope model and policy gate, but no network scanner.
6. Implement SQLite schema/migrations and repository.
7. Implement JSON export and basic terminal summary for a demo/empty scan.
8. Add structured logging and redaction.
9. Add unit tests and README/quickstart.
10. Add CI for Windows and Linux.

Acceptance criteria:
- `pip install -e .` succeeds on Windows and Linux supported Python versions.
- `securion --help` and `securion --version` work.
- `securion doctor` returns accurate dependency status without crashing if optional tools are absent.
- Invalid config/scope is rejected with actionable messages.
- Scope policy tests cover host mismatch, scheme/port/path restrictions, exclusions, redirects, expired authorization, and request budget.
- SQLite persistence survives close/reopen.
- JSON export validates against a versioned schema.
- Logs and reports redact configured secret patterns.
- No command claims to scan a target in Phase 1.

## Phase 2 — Source code baseline
Recommended first scanner integrations:
- SAST engine selected after language/platform evaluation.
- Secret scanner.
- SCA scanner for supported package manifests.
- SecuriON-owned checks for Android manifest/source configuration and selected web configuration.
- Normalize results to common finding model.

Acceptance:
- Unit tests with synthetic vulnerable and fixed code snippets.
- Tool unavailable state is `NOT_RUN`, not `PASS`.
- Findings link to file path and line range where available.
- Secret values never appear in console/report/log fixtures.

## Phase 3 — Web passive and controlled DAST
- Passive HTTP checks and security headers.
- TLS assessment through a suitable library/tool.
- ZAP adapter with health check and version detection.
- Explicit scope and request budget.
- API inventory and bounded API checks.
- Authentication test workflow configuration with test accounts only.

Acceptance:
- Local intentionally vulnerable lab and fixed counterpart.
- Out-of-scope redirects blocked.
- Rate limits/timeouts/cancellation tested.
- No destructive checks in default profile.

## Phase 4 — Android static analysis
- APK metadata and archive safety.
- Manifest analysis.
- Permission review.
- Secrets scanning on extracted text/resources.
- JADX/MobSF adapters.
- Android source-code checks.
- Dependency analysis for Gradle manifests/lockfiles where available.

Acceptance:
- Known-good and intentionally vulnerable APK fixtures.
- Archive traversal and decompression-bomb defenses.
- Missing tool produces clear partial/unsupported result.
- Report distinguishes APK static results from source and runtime coverage.

## Phase 5 — Runtime and business workflow testing
- ADB device discovery and explicit device selection.
- Emulator/device preflight and user confirmation.
- App install/launch only after confirmation.
- Runtime observation and safe network proxy integration.
- User-authored workflow test definitions for login, role boundaries, ownership, workflow sequencing, replay/idempotency.
- Backend API testing only when separately authorized and scoped.

Acceptance:
- Test-only accounts and synthetic data.
- Runtime tests do not access unrelated device data.
- Business rules are supplied by user or project spec; tool does not guess expected behavior.
- Test results are reproducible on documented emulator image.

## Phase 6 — Reporting, evaluation, and release
- HTML/PDF reports.
- Scan comparison.
- SARIF export if useful.
- Benchmark corpus and evaluation harness.
- Packaging and PyPI test release.
- GitHub release workflow and docs.

Acceptance:
- Precision/recall/F1 reported against labeled fixtures.
- Tool versions and ruleset versions included.
- Installation tested on Windows/Linux.
- Known limitations and third-party licenses published.

## Recommended initial tool choices

Do not add every scanner at once. Select adapters based on:
- supported languages and frameworks;
- stable machine-readable output (JSON/SARIF);
- license and redistribution terms;
- offline/local operation;
- Windows/Linux compatibility;
- maintenance activity and version pinning;
- false-positive behavior and ability to preserve source locations.

Candidates to evaluate:
- SAST: Semgrep or CodeQL (note CodeQL licensing and workflow constraints; do not assume all usage is freely redistributable).
- Secrets: Gitleaks or an equivalent dedicated scanner.
- SCA: OSV-Scanner, pip-audit, or ecosystem-native tools.
- Web DAST: OWASP ZAP.
- Mobile: MobSF, JADX, APKTool, ADB, Frida.

The AI agent must document the selected tool, version, installation method, license, and supported OS in an ADR before integration.
