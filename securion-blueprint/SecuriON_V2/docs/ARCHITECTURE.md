# Architecture and Technical Design

## 1. Architectural style

Use a **modular monolith with ports-and-adapters (hexagonal) boundaries** and a plugin registry. The CLI and orchestration layer must not depend directly on ZAP/MobSF internals. Vendor-specific details stay inside adapters.

Why:
- Simple local installation and debugging.
- Easier packaging for a student/open-source project.
- Clear boundaries for later plugin extraction.
- Avoids premature microservices, queues, and distributed deployment complexity.

## 2. Logical architecture

```text
CLI (Typer)
  |
Application services / command handlers
  |
Policy & scope gate ---- Configuration
  |
Scan orchestrator
  |---- Web target adapters
  |       |---- SecuriON HTTP checks
  |       |---- OWASP ZAP adapter
  |       |---- API checks
  |---- Codebase adapters
  |       |---- SAST
  |       |---- Secrets
  |       |---- SCA/dependencies
  |       |---- Config/IaC checks (future)
  |---- Android adapters
  |       |---- APK/manifest analysis
  |       |---- MobSF adapter
  |       |---- JADX/APKTool adapter
  |       |---- ADB/runtime adapter
  |
Finding normalizer & deduplicator
  |
Evidence sanitizer & validator
  |
Risk/context mapper
  |
Repository (SQLite metadata + local evidence files)
  |
Report renderers (JSON / HTML / PDF)
```

## 3. Suggested source tree

```text
securion/
├── pyproject.toml
├── README.md
├── AGENTS.md
├── LICENSE
├── CHANGELOG.md
├── src/securion/
│   ├── __init__.py
│   ├── main.py
│   ├── cli.py
│   ├── commands/
│   ├── core/
│   │   ├── orchestrator.py
│   │   ├── registry.py
│   │   ├── policy.py
│   │   ├── scope.py
│   │   ├── config.py
│   │   └── lifecycle.py
│   ├── models/
│   │   ├── scan.py
│   │   ├── asset.py
│   │   ├── finding.py
│   │   └── evidence.py
│   ├── adapters/
│   │   ├── base.py
│   │   ├── zap/
│   │   ├── mobsf/
│   │   ├── sast/
│   │   ├── secrets/
│   │   └── sca/
│   ├── modules/
│   │   ├── web/
│   │   ├── api/
│   │   ├── codebase/
│   │   └── android/
│   ├── analysis/
│   │   ├── normalize.py
│   │   ├── deduplicate.py
│   │   ├── confidence.py
│   │   ├── risk.py
│   │   └── mappings/
│   ├── evidence/
│   │   ├── collect.py
│   │   └── redact.py
│   ├── storage/
│   │   ├── database.py
│   │   ├── migrations/
│   │   └── repository.py
│   └── reporting/
│       ├── json.py
│       ├── html.py
│       └── pdf.py
├── rules/
├── config/
├── tests/
│   ├── unit/
│   ├── integration/
│   ├── fixtures/
│   └── evaluation/
└── docs/
```

## 4. Component responsibilities

### CLI
Parse arguments, display progress, map application errors to exit codes. No scanner implementation in CLI command functions.

### Application services
Validate input, create scan jobs, enforce policy, call orchestrator, persist results.

### Scope/policy gate
Central security boundary. Every network adapter receives a scope-limited client, not a raw unrestricted HTTP client. Redirects and DNS resolution must be revalidated to mitigate scope bypass and DNS rebinding. Avoid scanning resolved addresses outside the approved scope.

### Orchestrator
Select compatible scanners, schedule bounded tasks, collect ToolRun records, handle timeout/cancellation, and preserve partial results. It must not hide tool failures.

### Adapter interface
Every adapter declares:
- stable adapter ID and version;
- supported target types;
- required optional dependencies;
- whether it performs network activity;
- active/passive classification;
- supported test categories;
- configuration schema;
- execution timeout and resource constraints.

### Normalizer
Convert vendor-specific results into the common finding schema. Preserve original vendor rule IDs and raw output references, but do not place unredacted raw output into reports.

### Evidence service
Store minimal, sanitized evidence. Use content hashes and file permissions. HTML output must escape all untrusted strings.

### Risk engine
Severity and confidence are independent. Risk score must be explainable and must not override source evidence. Do not invent exploitability.

### Storage
SQLite for scan metadata, assets, findings, tool runs, and evidence metadata. Store binary evidence separately. Use migrations and transactions.

## 5. External tool integration strategy

Integrations are optional adapters, not hard runtime dependencies.

- OWASP ZAP: integrate as an optional official-engine adapter for web passive/active assessment. Prefer invoking a locally installed supported ZAP distribution/API and recording its exact version, configuration, exit status, and raw-result artifact. Start with passive checks and local lab validation. Active scans require explicit authorization, target allowlist, bounded time/request budget, and safe profile.
- MobSF: integrate as an optional official-engine adapter for Android APK/source analysis; dynamic workflows depend on MobSF setup and supported environment. Record exact version, scan configuration, execution status, and raw-result artifact. Do not upload artifacts to a remote MobSF service without explicit consent.
- SecuriON must not claim complete ZAP/MobSF feature parity. Adapter support must be documented per feature and version. Preserve vendor rule IDs and evidence references while normalizing findings. Do not bundle third-party executables by default; detect installed versions and provide setup guidance.
- JADX/APKTool: APK inspection/decompilation support. Treat extracted content as untrusted.
- ADB: device/emulator communication. Require explicit device selection and confirmation before installing or launching an app.
- SAST engine: choose one primary adapter for MVP after evaluating language coverage, JSON/SARIF output, licensing, offline behavior, and Windows/Linux support.
- Secrets scanner: use a dedicated scanner and redact matched values.
- SCA: parse lockfiles/manifests and use a vulnerability database/provider with clear freshness metadata. Network access should be explicit and documented.

Do not bundle third-party executables by default. Detect installed versions through `doctor`; let users install them from official sources.

## 6. Execution profiles

- `static`: local code/artifact analysis only; no target network requests.
- `passive`: safe HTTP observation and passive scanner rules; no payload mutation.
- `standard`: approved, bounded active checks in a controlled staging/lab target.
- `custom`: user-configured rule set and limits; policy gate still applies.

Profiles are policy presets, not guarantees that every test is safe. Each adapter declares actual behavior and required authorization.

## 7. Cross-platform design

- Use `pathlib`, `platform`, and Python APIs rather than shell-specific scripts.
- Invoke subprocesses using argument arrays, `shell=False`, explicit cwd, timeout, and sanitized environment.
- Detect Java/ADB/tool paths with configuration overrides.
- Use OS-specific capability checks in `doctor`.
- Keep core static checks usable without Android SDK or external scanners.
- Test on Windows and Linux CI. Dynamic Android tests may run in a dedicated Linux CI runner or documented local lab.

## 8. Failure handling

Every test has one execution state:
`PASS`, `FINDING`, `NOT_RUN`, `INCONCLUSIVE`, `ERROR`, `UNSUPPORTED`.

A failed scanner must not be represented as a clean result. Partial scan results must be preserved and clearly marked.

## 9. Performance and limits

All network adapters must support connect/read timeouts, total deadline, max requests, max redirects, concurrency limit, and rate limit. Default limits must be conservative and configurable. Add cancellation and an emergency stop.

## 10. Security boundaries

The framework itself processes hostile URLs, archives, source code, APKs, scanner output, and report data. Validate archive paths against traversal, impose file size/decompression limits, avoid executing project code, sandbox external tools where feasible, and escape all report content.
