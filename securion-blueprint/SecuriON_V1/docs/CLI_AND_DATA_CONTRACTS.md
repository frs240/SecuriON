# CLI and Data Contracts

This document defines the intended user-facing CLI and stable internal data structures. Commands are specifications until implemented.

## 1. CLI design

Executable name: `securion` (provisional; package availability must be checked before publication).

### Phase 1 commands
```bash
securion --help
securion --version
securion doctor
securion config validate --file ./securion.yaml
securion scan list
securion report show SCAN_ID
securion report export SCAN_ID --format json
```

### Planned assessment commands
```bash
securion web scan --url https://staging.example.test --profile passive
securion api scan --base-url https://api.staging.example.test --profile passive
securion code scan --path ./repository --profile static
securion mobile scan --apk ./app-debug.apk --profile static
securion mobile source --path ./android-project --profile static
securion mobile runtime --package com.example.app --device emulator-5554
```

### Explicit active-test confirmation
Active scans must require a scope file and an interactive or explicit non-interactive acknowledgement:
```bash
securion web scan \
  --url https://staging.example.test \
  --scope ./authorized-scope.yaml \
  --profile standard \
  --confirm-authorized
```
In CI, `--confirm-authorized` must not bypass scope validation, target allowlists, budgets, or policy restrictions. Never infer authorization from a URL or repository name.

## 2. Exit codes (proposed)

- `0`: command completed; no confirmed findings (does not mean secure).
- `1`: one or more findings; configurable CI policy may alter behavior.
- `2`: invalid arguments/configuration/scope.
- `3`: required dependency missing or unsupported environment.
- `4`: scanner execution error or incomplete run.
- `5`: interrupted/cancelled.
- `6`: internal error.

Document exact semantics in `--help`. Machine-readable output should include overall scan status separately from process exit code.

## 3. Scope YAML example

```yaml
authorization:
  acknowledged: true
  owner: "Project owner / organization"
  purpose: "Authorized staging assessment"
  expires_at: "2026-12-31T23:59:00Z"

targets:
  - scheme: "https"
    host: "staging.example.test"
    ports: [443]
    path_prefixes: ["/"]
    include_subdomains: false

exclusions:
  hosts: ["payments-provider.example"]
  paths: ["/admin/destructive-operation"]

limits:
  max_requests: 500
  max_concurrency: 2
  requests_per_second: 1
  max_duration_seconds: 900
  max_redirects: 3

allowed_categories:
  - passive_http
  - headers
  - tls
  - bounded_injection_checks

forbidden_categories:
  - denial_of_service
  - brute_force
  - credential_stuffing
  - destructive_actions
  - data_exfiltration
```

The sample host is illustrative and must be replaced. Scope parser must validate dates, ports, host syntax, and contradictory include/exclude rules.

## 4. Common data model

### Scan
- `scan_id`: UUID.
- `created_at`, `started_at`, `finished_at`: UTC timestamps.
- `target_type`: `web`, `api`, `codebase`, `android_apk`, `android_source`, `android_runtime`.
- `target_display`: sanitized identifier.
- `scope_id`: reference to scope record.
- `profile`: `static`, `passive`, `standard`, `custom`.
- `status`: `queued`, `running`, `completed`, `partial`, `failed`, `cancelled`.
- `tool_versions`: map of adapter/tool to version.
- `ruleset_versions`: map of ruleset to version/hash.
- `environment`: OS, Python, relevant SDK/runtime versions.
- `summary`: counts by severity/status.
- `limitations`: list of explicit limitations.

### Finding
- `finding_id`: stable internal UUID.
- `fingerprint`: deterministic deduplication key.
- `title`, `description`, `impact`, `recommendation`.
- `category`, `sub_category`.
- `asset_id`, `location` (URL/file path/component/endpoint).
- `code_location` (optional structured source location): `file_path` relative to scan root, `start_line`, `end_line`, `start_column`, `end_column`, and optional `symbol` (function/class/method). For source-code findings, populate every field supplied by the source engine; never invent missing line/column values.
- `severity`: `critical`, `high`, `medium`, `low`, `informational`, `unknown`.
- `confidence`: `high`, `medium`, `low`.
- `validation_status`: `confirmed`, `potential`, `needs_review`, `rejected`.
- `execution_status`: `finding`.
- `source_adapter`, `source_rule_id`, `source_tool_version`.
- `references`: standards/advisories with version and identifier.
- `evidence_ids`: list of sanitized evidence records.
- `first_seen`, `last_seen`.
- `cwe_ids`, optional `cvss` object.
- `false_positive_reason`, optional reviewer note.

### Evidence
- `evidence_id`, `finding_id`.
- `kind`: `http_metadata`, `code_location`, `manifest_value`, `tool_excerpt`, `runtime_observation`, `test_result`.
- `summary`: short sanitized explanation.
- `artifact_path`: local relative path, not arbitrary absolute path.
- `sha256`: content integrity hash.
- `redactions`: metadata describing redacted fields, never the secret itself.
- `collected_at`.
- `sensitive`: boolean; sensitive evidence is excluded from exports by default.

### ToolRun
- `adapter_id`, `tool_name`, `tool_version`.
- `started_at`, `finished_at`, `exit_code`.
- `status`: `success`, `partial`, `not_run`, `error`, `timeout`, `cancelled`.
- `command_metadata`: sanitized arguments; never include tokens/secrets.
- `stdout_artifact`, `stderr_artifact`: sanitized references.
- `error_code`, `error_summary`.

## 5. Report requirements

Every report must include:
- project/scan identifier and creation time;
- authorized scope and exclusions (sanitized);
- target type and profile;
- tool/adapter versions and ruleset versions;
- findings with severity, confidence, validation state, evidence, remediation, and source locations (relative file path plus line range/column when supplied by the engine);
- tests executed, not run, unsupported, and errored;
- limitations and environment;
- statement: “No findings detected” is limited to tests actually executed and does not prove the target is secure.

## 6. Output formats

- JSON: stable machine-readable schema; version the schema.
- HTML: self-contained or clearly documented assets; escape untrusted strings; no remote scripts.
- PDF: optional renderer after HTML/JSON are stable.
- SARIF: recommended for source-code findings and CI integration; preserve rule IDs and physical locations when importing/exporting.

### Terminal and report parity

The terminal summary and exported reports MUST be generated from the same persisted scan result. The terminal should show scan status, counts by severity, key findings, and report paths. The HTML report is the human-readable full copy; JSON is the machine-readable copy. Exporting a report must not launch a second scan or alter findings. If a scan is partial, cancelled, or has adapter errors, that status must be visible in both terminal output and reports.

## 7. Configuration

Configuration must support:
- default profile and timeouts;
- optional tool executable paths;
- data/evidence directories;
- logging level and redaction;
- enabled adapters;
- request budgets;
- language-specific rulesets;
- report defaults.

Never store authorization tokens or passwords in plaintext config. Prefer environment variables or OS credential stores where appropriate.
