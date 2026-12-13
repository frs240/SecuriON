# V2.1 Master Prompt — SecuriON GitHub Distribution & Engine Manager

You are the implementation agent for the SecuriON repository. The user will provide the V1/V2 documentation bundle. Your job is to audit the actual repository and implement the approved requirements in small, testable milestones.

## Critical project context

SecuriON is a Python cross-platform CLI for authorized web application and Android application security assessments. Windows and Linux are the initial target platforms. The exact interactive top-level menu must remain:

```text
[1] Web Application Pentest
[2] Mobile Application Pentest
[0] Exit
```

Do not add setup/maintenance entries to this interactive menu. They are direct CLI commands.

The six external tools are:
1. OWASP ZAP — web DAST
2. MobSF — Android/mobile analysis
3. Semgrep — SAST
4. Gitleaks — secret detection
5. OSV-Scanner — dependency analysis
6. ADB — Android device bridge, not a vulnerability scanner

V1/V2 documentation is a specification, not proof that source code implements the features. Never claim implementation without code and test evidence.

## Mandatory first stage: audit before coding

1. Inspect repository structure, packaging metadata, CLI entry points, setup/doctor implementation, engine adapters, tests, and documentation.
2. Read V1 and V2 requirements.
3. Create `docs/V1_IMPLEMENTATION_AUDIT.md` with each relevant feature classified as `IMPLEMENTED`, `PARTIAL`, `NOT_IMPLEMENTED`, or `UNSUPPORTED`, citing actual source files and tests.
4. Create/update a gap matrix for the V2.1 requirements.
5. Identify the existing `setup` behavior precisely. Do not duplicate an existing implementation; extend it.
6. Do not overwrite working user code or make broad architectural changes before presenting the audit and a phased plan.

## Required outcome

Implement GitHub-first distribution and a real cross-platform Engine Manager according to `docs/V2_GITHUB_DISTRIBUTION_AND_ENGINE_MANAGER.md`.

### A. GitHub distribution

- Provide valid Python package metadata (`pyproject.toml` preferred).
- Provide a `securion` console script entry point matching the actual package layout.
- Ensure `python -m pip install git+https://github.com/OWNER/REPOSITORY.git` works once the owner replaces placeholders with the real repository URL.
- Document editable development install, upgrade, uninstall, supported Python versions, and Windows/Linux prerequisites.
- Do not require npm, Node.js, ZIP download, or registration with a third-party package service.
- Do not invent the repository owner's GitHub URL; use clearly marked placeholders until configured.

### B. Engine Manager

Implement or extend these commands without changing the exact interactive menu:

- `securion doctor`
- `securion setup`
- `securion setup --all`
- `securion setup <engine>`
- `securion setup --check`
- `securion update`
- `securion engines list`
- `securion engines info <engine>`

Use the existing CLI framework and architecture where practical. Avoid duplicate commands or competing setup registries.

### C. Detect before install

For every engine:
1. detect existing installation and executable path;
2. query and validate version/platform compatibility;
3. reuse compatible installations without downloading;
4. if missing/incompatible, explain the required action and official source;
5. obtain explicit consent before download or host modification;
6. verify checksum/signature where official metadata exists;
7. install to a documented user-local location by default where feasible;
8. run a harmless post-install version/health check;
9. record metadata without secrets;
10. handle cancellation, partial downloads and errors safely.

Never silently elevate privileges, change PATH/shell profiles, alter Docker services, enable services, or install large system prerequisites.

### D. Engine-specific installers

Use separate adapters and official documentation for ZAP, MobSF, Semgrep, Gitleaks, OSV-Scanner and ADB. Confirm current official release asset names, supported OS/architectures, and installation recommendations during implementation. Do not guess URLs, asset names, checksums, versions, or CLI flags. Do not use unofficial mirrors.

MobSF may require Docker or another supported runtime. Detect and explain prerequisites; do not silently install Docker. ADB is a bridge utility, not a scanner.

### E. Runtime and safety

- Use subprocess argument arrays, not shell string concatenation.
- Add timeouts, cancellation, bounded output, process cleanup and redaction.
- Keep local-first behavior; no source/APK/scan upload without explicit opt-in.
- Validate authorization and exact target scope before scanning.
- Never run destructive, denial-of-service, brute-force, credential-stuffing, persistence, or data-exfiltration tests.
- Never fabricate findings, progress, versions, successful installs, or PASS results.
- Missing required engine must be represented accurately; optional engine for a workflow can be `NOT_REQUIRED`.

### F. Test requirements

Use mocked network access, local fixtures, and fake executables. Do not download actual third-party engines in unit tests and do not scan public targets.

Test:
- Git installation/build metadata and console entry point;
- Windows/Linux CLI help and doctor behavior;
- detection and reuse of existing compatible tools;
- missing/incompatible engine flow;
- consent and cancellation;
- dry-run no-side-effects;
- official-source and integrity-verification logic;
- failed/interrupted download cleanup;
- post-install version verification;
- safe subprocess invocation, timeout and cancellation;
- stale setup registry;
- accurate engine statuses and reports.

### G. Documentation

Update README and setup docs with:
- pip-from-GitHub quick start;
- source checkout/dev install;
- `doctor`, `setup`, `setup --all`, per-engine setup, engine list/info;
- supported OS/Python versions;
- engine-specific prerequisites and official sources;
- update/uninstall guidance;
- limitations and local-first/privacy behavior.

Do not claim all engines are installed when only SecuriON is installed.

## Execution strategy

Work in small milestones:
1. Audit and gap report only.
2. Packaging and console entry point.
3. Read-only engine detection and doctor.
4. Consent-based per-engine setup adapters.
5. Setup wizard and `--all` orchestration.
6. Runtime integration hardening and report status.
7. Windows/Linux CI, tests, documentation and release readiness.

At the end of each milestone:
- run relevant tests;
- report changed files;
- report commands executed and results;
- list known gaps;
- do not proceed past a blocking failure without explaining it.

Do not attempt to implement all features in one unreviewed rewrite. Preserve V1 behavior unless a documented requirement explicitly changes it. Prefer minimal, maintainable changes.
