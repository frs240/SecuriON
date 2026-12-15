# SecuriON

**One CLI for web, Android, and code security assessments.**  
Clear scope. Consistent findings. Reports you can trace.

[![CI](https://github.com/frs240/SecuriON/actions/workflows/ci.yml/badge.svg)](https://github.com/frs240/SecuriON/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/securion-cli)](https://pypi.org/project/securion-cli/)
[![Python](https://img.shields.io/pypi/pyversions/securion-cli)](https://pypi.org/project/securion-cli/)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

SecuriON brings established security tools and built-in checks together behind one CLI, one scope model, and one reporting workflow. It records what ran—and clearly marks checks that could not run.

> **Authorized testing only.** Scan systems and applications you own or have explicit permission to assess.

## What it scans

| Target | Coverage |
|---|---|
| **Code** | SAST, exposed secrets, and Python dependency vulnerabilities |
| **Web** | Passive checks for headers, cookies, CORS, TLS, mixed content, and exposed configuration |
| **Android APK** | Compiled manifest analysis; no decompilation or execution |
| **Android source** | Java/Kotlin rules and Gradle dependency inventory |

## Install

Requires **Python 3.11+**. Windows and Linux are tested; macOS is currently untested.

**Basic installation**

```console
python -m pip install securion-cli
```

**With optional engines and PDF export**

```console
python -m pip install "securion-cli[engines,pdf]"
```

The `engines` extra installs Semgrep and pip-audit. OWASP ZAP, MobSF, and ADB are separate tools and must be installed or made available independently.

If the `securion` command is not on your `PATH`, run it through Python instead:

```console
python -m securion --help
```

## Get started

Check the installation and available integrations:

```console
securion --version
securion doctor
securion --help
```

Run a built-in secret scan without installing external engines:

```console
securion code scan --path ./your-project --checks secrets
```

## Scan commands

**Code**

```console
securion code scan --path ./repo
```

**Web** — requires an authorization scope file:

```console
securion web scan --url https://staging.example.test --scope ./config/authorized-scope.example.yaml
```

**Android APK**

```console
securion mobile scan --apk ./app.apk
```

**Android source**

```console
securion mobile source --path ./android-project
```

Use `securion <command> --help` to see command-specific options. For code scans, `--checks` accepts `sast`, `secrets`, and `dependencies`.

## Reports

Every scan is saved as a result that can be viewed or exported later—exporting does not run the scan again.

```console
securion report show <scan-id>
securion report export <scan-id> --format html
securion report export <scan-id> --format json
securion report export <scan-id> --format sarif
securion report export <scan-id> --format pdf
securion report compare <baseline-id> <current-id>
```

Reports are stored in `<data-dir>/reports/<scan-id>/`.

## Engines

SecuriON coordinates tools; it does not bundle or automatically start every engine.

| Tool | Use | Requirement |
|---|---|---|
| Semgrep | SAST | Optional `engines` extra |
| pip-audit | Python dependencies | Optional `engines` extra |
| OWASP ZAP | Web scanning | Java 17+ and a running ZAP daemon |
| MobSF | APK analysis | Running MobSF server, commonly through Docker |
| ADB | Android tooling | Android SDK Platform Tools |

Check what is available:

```console
securion doctor
securion engines info semgrep
securion setup --check
```

A missing engine is reported as **NOT RUN**, with a reason. It is never silently treated as a passing check.

## Safety and current limits

- Web scans require an explicit scope file. Redirect destinations are checked against that scope.
- Credential guessing, brute force, destructive tests, denial-of-service tests, and data exfiltration are out of scope.
- TLS verification is not disabled for client traffic.
- A clean report means no issue was detected by the checks that actually ran; it is not a guarantee that the target is secure.
- ZAP active scanning, authentication flows, API security testing, business-logic testing, Android runtime testing, and Android dependency CVE matching are **not implemented**.

The interactive menu is also a placeholder. Use the CLI commands in this README for available scans.

## Development

```console
python -m pytest
python -m ruff check .
python -m ruff format .
python scripts/check_push_safety.py
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for contribution guidelines and [SECURITY.md](SECURITY.md) for vulnerability reports.

## License

MIT — see [LICENSE](LICENSE). Each external engine remains subject to its own license.
