# V2.1 — GitHub Distribution, Cross-Platform Setup & Engine Manager

**Status:** Normative implementation specification  
**Applies to:** SecuriON V2 enhancement after the V1 implementation audit  
**Platforms:** Windows and Linux first  
**Principle:** Detect first, reuse valid installations, install only what is missing or explicitly requested.

## 1. Goals

SecuriON must be straightforward to obtain from the public GitHub repository and must manage its external engines without requiring users to download the repository ZIP manually or register with a third-party package service.

This document extends V2. It does not claim that these capabilities already exist in V1 or V2 source code. The coding agent must audit the repository and implement the requirements below.

### User experience goals

- Install SecuriON from the Git repository using Python packaging and pip.
- Launch the CLI using the `securion` command after installation.
- Run `securion doctor` to inspect the host and all configured engines.
- Run `securion setup` for an interactive setup wizard.
- Run `securion setup --all` to install compatible missing engines.
- Run `securion setup <engine>` to install or repair one engine.
- Reuse compatible engines already installed on the host.
- Never re-download a compatible engine during ordinary setup.
- Make engine installation optional and modular. A web-only user should not need Android tooling.

## 2. Distribution from GitHub

### 2.1 Python package

The repository must provide valid Python packaging metadata (`pyproject.toml` preferred) and a console entry point:

```toml
[project.scripts]
securion = "securion.cli:app"
```

The actual import path must match the implemented CLI. Do not copy this example blindly if the package layout differs.

Document these installation commands after the repository owner chooses the final repository URL:

```bash
python -m pip install git+https://github.com/OWNER/REPOSITORY.git
securion
```

For development:

```bash
git clone https://github.com/OWNER/REPOSITORY.git
cd REPOSITORY
python -m pip install -e ".[dev]"
```

The public README must clearly state supported Python versions, Windows/Linux support, installation prerequisites, upgrade and uninstall commands, and known limitations.

### 2.2 No manual ZIP requirement

The primary user path must not require downloading a ZIP file from GitHub. `pip` installing from the Git URL is acceptable; `git clone` is an alternative for development or users who want the source tree.

### 2.3 Python dependencies

Declare runtime dependencies in project metadata with compatible version ranges. Do not use `npm`, Node.js, or npm account registration for SecuriON's installation workflow. Do not require users to create accounts with package registries or vendor portals merely to install SecuriON.

Do not bundle third-party engine binaries into the Python package unless licensing, redistribution rights, platform compatibility, update process, and security review explicitly permit it.

## 3. CLI command contract

Preserve the existing exact top-level interactive menu:

```text
[1] Web Application Pentest
[2] Mobile Application Pentest
[0] Exit
```

Setup and maintenance commands are direct CLI commands, not additional top-level interactive menu choices.

Required commands:

| Command | Required behavior |
|---|---|
| `securion` | Open the existing interactive main menu |
| `securion doctor` | Read-only host, Python, permissions, and engine diagnostics |
| `securion setup` | Interactive wizard; detect first, then offer missing/incompatible engines |
| `securion setup --all` | Install all missing compatible engines; ask before privileged or system-wide changes |
| `securion setup <engine>` | Install/repair only the named supported engine |
| `securion setup --check` | Check setup prerequisites without installing |
| `securion update` | Update SecuriON only, unless an explicit engine-update option is separately approved |
| `securion engines list` | List engines, status, version, installation source and capabilities |
| `securion engines info <engine>` | Show engine-specific requirements and supported integration modes |

Engine identifiers: `zap`, `mobsf`, `semgrep`, `gitleaks`, `osv-scanner`, `adb`.

The implementation may add flags such as `--yes`, `--dry-run`, `--user`, or `--system` only with safe documented semantics. Never make privileged changes silently.

## 4. Detect-before-install lifecycle

Every setup operation MUST follow this sequence:

1. Identify OS, architecture, Python version, shell, and relevant permissions.
2. Discover existing installations using documented locations, PATH, known package metadata, and supported version commands.
3. Validate that each detected installation is executable and its version is supported.
4. Reuse a compatible installation; do not download or reinstall it.
5. If missing or incompatible, show the proposed installation method, source, version, disk requirement when known, and any prerequisites.
6. Obtain explicit user consent before downloading or changing the host.
7. Download only from official project release pages, official package repositories, or documented official distribution channels over HTTPS.
8. Verify integrity using official checksums/signatures where published. Never invent checksums. If no verification metadata is available, explain the limitation and require explicit confirmation according to the security policy.
9. Install in a predictable, documented location. Prefer a SecuriON-managed user-local directory when feasible; avoid system-wide modifications by default.
10. Verify executable presence, version, and a harmless health/version command.
11. Record installation metadata and report success only after verification.
12. On failure, preserve useful logs, clean incomplete temporary files safely, and report recovery steps.

A compatible existing installation must not be downloaded again. A user-requested upgrade or repair may replace it only after showing the current and target versions and receiving consent.

## 5. Engine-specific installation adapters

Use a dedicated installer/locator adapter per engine. Do not assume one universal installation command works on every OS.

| Engine | Detection and installation guidance |
|---|---|
| OWASP ZAP | Detect official ZAP executable/installation and supported API mode. Use official ZAP distribution channels and documented OS-specific installation options. |
| MobSF | Detect Docker and/or supported native installation. Docker-based setup must verify Docker availability and daemon access. Do not silently install or enable Docker. |
| Semgrep | Detect supported CLI and version. Use official documented Python package or official binary installation route compatible with the platform. |
| Gitleaks | Detect executable and version. Prefer official release artifacts or documented official package-manager routes. |
| OSV-Scanner | Detect executable and version. Prefer official release artifacts or documented official package-manager routes. |
| ADB | Detect Android SDK Platform Tools and `adb` executable. Offer official Platform Tools installation instructions or supported download route. ADB is a device bridge, not a vulnerability scanner. |

The exact commands, asset names, supported architectures, and version constraints must be researched against official documentation during implementation. Do not hardcode stale release versions without a maintenance strategy. Never scrape unofficial download mirrors.

If an engine's official distribution requires Docker, Java, Android SDK, or another prerequisite, diagnose and explain it. Do not silently install a large system dependency or modify services.

## 6. Installation state and configuration

Persist a small local setup registry, preferably within the existing SecuriON configuration directory. It should record:

- engine identifier and adapter version;
- detected executable path or service endpoint;
- installed version;
- installation method and source URL/domain;
- install timestamp;
- integrity verification status and verification method;
- last health-check timestamp/result;
- user-local vs system installation scope;
- relevant configuration references (never secrets in plaintext).

The registry is advisory, not authoritative. Revalidate executable path and version at runtime; users may move or uninstall tools.

Do not store access tokens, passwords, or secrets in logs or setup metadata. Use OS-appropriate secret storage if credentials are ever required.

## 7. Runtime engine invocation

- Prefer argument arrays with subprocess APIs; never interpolate user input into shell command strings.
- Avoid `shell=True` unless a documented platform-specific necessity exists and input is safely handled.
- Apply timeouts, cancellation, bounded output capture, and process cleanup.
- Capture stdout/stderr and exit code as artifacts, with redaction and size limits.
- Record exact executable, version, arguments with sensitive values redacted, working directory, environment overrides, start/end time, and adapter version.
- Validate target/scope before launching any scanner.
- Do not automatically expose a scanner service to network interfaces. Bind local services to loopback unless the engine's documented workflow requires otherwise and the user explicitly approves.
- Never treat process exit code alone as proof that the target is secure. Parse real output and preserve engine status.

## 8. Status model

Use explicit statuses:

- `AVAILABLE`: compatible engine detected and health check passed.
- `MISSING`: no installation found.
- `INCOMPATIBLE`: found but unsupported version/platform.
- `NEEDS_CONFIGURATION`: executable exists but required configuration is absent.
- `ERROR`: detection or health check failed.
- `NOT_REQUIRED`: not needed for the selected workflow.
- `INSTALL_CANCELLED`: user declined installation.
- `INSTALL_FAILED`: installation or verification failed.

A missing engine must never result in a fabricated PASS or an empty successful scan.

## 9. Security and user consent

- No silent downloads or execution of third-party binaries.
- No silent elevation, sudo, administrator prompts, PATH mutation, shell profile edits, Docker daemon changes, service enablement, or firewall changes.
- Show source, version, destination, and actions before installation.
- Support `--dry-run` to show planned operations without changing the host.
- Respect cancellation and clean temporary files.
- Verify official signatures/checksums where available.
- Do not execute downloaded artifacts until verification and consent requirements are met.
- Do not send source code, APKs, scan targets, or artifacts to remote services unless the user explicitly opts in. Local-first is the default.
- Keep licensing notices and third-party attribution for all engine integrations.

## 10. GitHub release and maintenance

Repository maintainers should provide:

- README quick-start for pip-from-GitHub and source checkout;
- supported platform/Python matrix;
- documented engine setup matrix;
- release notes and versioning;
- automated tests for packaging and console entry point;
- dependency and supply-chain checks for SecuriON's own Python package;
- CI checks on Windows and Linux;
- no committed engine binaries, credentials, local scan data, or generated reports;
- clear instructions for reporting installer failures.

A future tagged release may publish platform-specific SecuriON executables, but that is optional and must not block the Python-from-GitHub workflow.

## 11. Required tests

At minimum:

1. pip installation from a local Git repository/test fixture builds successfully.
2. `securion --help` and `securion doctor` work after package installation.
3. Console entry point resolves correctly on Windows and Linux CI.
4. Existing compatible engine is detected and reused without download.
5. Missing engine triggers a clear consent prompt.
6. Declined installation causes no host changes.
7. `--dry-run` performs no downloads or writes outside temporary test paths.
8. Unsupported OS/architecture is reported as unsupported, not falsely successful.
9. Checksum/signature verification logic is tested using local fixtures.
10. Interrupted/failed downloads do not leave executable partial artifacts.
11. Install verification checks the actual version/health command.
12. Runtime invocation uses safe argument arrays, timeouts and cancellation.
13. Engine absent from a workflow is marked `NOT_REQUIRED`; required but missing engine is not reported as PASS.
14. Setup registry is revalidated and stale paths are handled.
15. Tests never download real engines or scan public targets; use mocked network, local fixtures, and fake executables.

## 12. Acceptance criteria

V2.1 is complete only when:

- A clean Windows and Linux environment can install SecuriON from the GitHub repository using the documented pip command.
- The `securion` command is available after installation.
- `doctor` accurately detects existing engines and their versions.
- `setup` offers missing engines and reuses compatible existing installations.
- `setup --all` does not reinstall engines already present and compatible.
- Every install is sourced from official channels and verified as far as official metadata permits.
- The user explicitly approves downloads and host modifications.
- No npm or third-party account registration is required for the standard installation path.
- Engine status and limitations appear accurately in CLI and reports.
- Tests pass on supported Windows/Linux CI.
- Documentation distinguishes implemented features from planned/unsupported features.

## 13. Important clarification

Installing SecuriON from GitHub does **not** automatically mean all six engines are installed. SecuriON is the orchestrator; the engines are separate tools with their own runtimes and licenses. The desired behavior is: install SecuriON once, detect what is already on the computer, then install only missing engines that the user chooses or explicitly requests with `--all`.
