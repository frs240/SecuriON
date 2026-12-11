# Changelog

All notable changes to SecuriON are recorded here.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/);
versioning follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added — Phase 1: foundation

- Python package using the `src/` layout, installable with `pip install -e .`.
- Typer CLI with `--help`, `--version`, and an exit-code contract documented in help.
- `securion doctor`: reports Python, platform, package version, configuration
  validity, database health, and the availability of each planned external engine.
  Missing optional tools are reported as `NOT AVAILABLE` and never crash the CLI.
- Configuration loading with schema validation; unknown keys, invalid types, and
  plaintext secrets in the config file are rejected with actionable messages.
- Authorization/scope model and policy gate: host, scheme, port, path-prefix,
  subdomain, exclusion, expiry, and request-budget rules, plus redirect
  revalidation and profile gating. No network adapter is implemented yet.
- Common data model: `Scan`, `Finding`, `Evidence`, `ToolRun`, `CodeLocation`,
  and the documented status/severity/confidence enums. Fingerprints are
  deterministic; missing line/column values stay absent and are never invented.
- Redaction of secrets and sensitive fields in logs, command metadata, and reports.
- SQLite storage with versioned migrations and repositories, including upsert by
  fingerprint so repeated runs update a finding rather than duplicating it.
- JSON (versioned schema) and self-contained HTML reports, rendered from the same
  persisted scan result as the terminal summary. Report export never re-runs a scan.
- Interactive menu limited to Web Application Pentest, Mobile Application
  Pentest, and Exit. Both assessment entries report `NOT_IMPLEMENTED` with the
  phase that will deliver them; no scan is simulated.
- Unit and integration tests (188), Ruff lint/format configuration, and CI for
  Windows and Linux on Python 3.11-3.13.

### Notes

- No scanner adapter (ZAP, MobSF, SAST, secrets, SCA) is implemented. Assessment
  commands exit with code 3 and state clearly that no scan was performed.
- The package name `securion-cli` and executable `securion` are provisional.
