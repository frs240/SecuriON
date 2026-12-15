# SecuriON

**One CLI for Web, Android, and Code Security Assessment.**

Assess with clear scope. Track every check. Export reports you can verify.

[![CI](https://github.com/frs240/SecuriON/actions/workflows/ci.yml/badge.svg)](https://github.com/frs240/SecuriON/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/securion-cli)](https://pypi.org/project/securion-cli/)
[![Python](https://img.shields.io/pypi/pyversions/securion-cli)](https://pypi.org/project/securion-cli/)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

SecuriON brings security scanners and built-in checks into one command-line workflow. It uses a shared scope model, consistent findings, and traceable reports. A check that does not run is reported as **NOT RUN**—never as a pass.

> **Authorized testing only.** Assess systems and applications you own or have explicit permission to test.

---

## SecuriON CLI

```text
  ____              _ ____   ___  _   _
 / ___|  ___  ___  | |  _ \ / _ \| \ | |
 \___ \ / _ \/ __| | | |_) | | | |  \| |
  ___) |  __/ (__  | |  _ <| |_| | |\  |
 |____/ \___|\___| |_|_| \_\\___/|_| \_|

          SECURION SECURITY ASSESSMENT
                     v0.2.3

               AUTHORIZED TESTING ONLY
```

## Install

**Requirements:** Python 3.11+. Windows and Linux are tested; macOS is currently untested.

Install SecuriON together with its supported optional engines and PDF export in one step:

```bash
python -m pip install --upgrade "securion-cli[engines,pdf]"
```

This installs the SecuriON CLI, Semgrep, pip-audit, and PDF export support. OWASP ZAP, MobSF, and ADB are separate tools and must be installed or made available independently.

> Already have an older version? The `--upgrade` option updates it and installs the requested extras in the same command.

Check the installed version:

```bash
securion --version
```

### If Windows says `securion is not recognized`

The install succeeded; pip put `securion.exe` in a per-user Scripts directory that is
not on your `PATH`. pip says so itself, in the line beginning
`WARNING: The script securion.exe is installed in ...`. Two fixes:

**Use the module form.** It needs no `PATH` change and always works:

```powershell
python -m securion
python -m securion --version
```

Every `securion ...` command in this README works the same way as
`python -m securion ...`.

**Or put the directory pip named on your `PATH`, once:**

```powershell
$dir = "$env:APPDATA\Python\Python314\Scripts"   # the path pip reported
[Environment]::SetEnvironmentVariable(
    "Path", [Environment]::GetEnvironmentVariable("Path", "User") + ";$dir", "User")
```

**Then close every terminal and open a new one.** Windows gives each process the `PATH`
it had when it started, so a change does not reach terminals that are already open —
including the one you ran the command in. If you skip this, the same "not recognized"
message appears even though the `PATH` is now correct.

Or let the repository do it, which also explains what it changed:

```powershell
python scripts/fix_path.py            # report only
python scripts/fix_path.py --apply    # add the user PATH entry
```

Confirm which one you are running:

```powershell
securion --version          # works after the new terminal
python -m securion --version  # works immediately
```

---

## Quick Start

Start SecuriON directly from your terminal:

```bash
securion
```

In an interactive terminal, the menu appears and is navigated with the **arrow keys**
(Enter to choose). Typing a number still works.

```text
  SecuriON - select an assessment:

  [1] Web Application Pentest
  [2] Mobile Application Pentest
  [0] Exit
```

Selecting `1` or `2` runs the same assessment as the command line, with the same
validation:

- **[1] Web** asks for a URL. If you already have a scope file, point at it. If you do
  not, SecuriON asks whether you own the target or are authorized to test it, who is
  authorizing, and why — then writes a scope covering **that one host, for a few hours,
  at one request per second**, and runs the passive checks.

  The written scope is a record of your answers, so SecuriON asks rather than assumes.
  Decline the question and no file is written and no request is sent. To widen a scope,
  edit the file by hand; that edit is the record of you deciding to.

- **[2] Mobile** asks for an APK or an Android project directory, then runs the matching
  static analysis. No MobSF server is required.

The summary is printed, then you return to the menu. Choose `0` to leave.

> **A local file is not a web target.** Pasting `file:///.../index.html` as a URL is
> refused, with a pointer to `securion code scan --path`. A web scan needs an `http` or
> `https` URL; source code is scanned without touching the network.

Check your environment and available commands:

```bash
securion --version
securion --help
securion doctor
```

Run the built-in secret check against a project:

```bash
securion code scan --path ./your-project --checks secrets
```

The secret scanner is built in, so this runs without any external engine.

Every `securion ...` command can also be run as `python -m securion ...`.

---

## Scan Your Project

### 1. Code Security

Scan source code, exposed secrets, and Python dependencies:

```bash
securion code scan --path ./repo
```

Choose specific checks when needed:

```bash
securion code scan --path ./repo --checks sast,secrets,dependencies
```

### 2. Web Application

Web scanning requires an explicit authorization scope file:

```bash
securion web scan --url https://staging.example.test --scope ./authorized-scope.yaml
```

### 3. Android APK

Inspect the compiled APK manifest. This mode does not decompile or execute the application:

```bash
securion mobile scan --apk ./app.apk
```

Connect to MobSF when it is available:

```bash
securion mobile scan --apk ./app.apk --mobsf
```

### 4. Android Source

Analyze Java/Kotlin source and inspect the Gradle dependency inventory:

```bash
securion mobile source --path ./android-project
```

Use command-specific help to see all available options:

```bash
securion code scan --help
securion web scan --help
securion mobile scan --help
securion mobile source --help
```

---

## Scan Coverage

| Command | Coverage | Network access |
|---|---|---|
| `code scan` | SAST, built-in secret checks, and Python dependencies | Only with `--allow-advisory-network` for advisory lookups |
| `web scan` | Passive checks for headers, cookies, CORS, TLS, mixed content, and exposed configuration | Yes; an authorization scope file is required |
| `mobile scan` | Reads the APK compiled manifest | Only when `--mobsf` is used |
| `mobile source` | Java/Kotlin rules and Gradle dependency inventory | No |

The web scanner performs passive checks. It does not perform destructive testing or attempt to bypass the declared scope.

---

## Engines & Environment

SecuriON coordinates external tools; it does not bundle or automatically start every engine.

| Engine | Purpose | Requirement |
|---|---|---|
| Semgrep | Static application security testing (SAST) | Installed by the `engines` extra |
| pip-audit | Python dependency vulnerability checks | Installed by the `engines` extra |
| OWASP ZAP | Web security scanning | Java 17+ and a running ZAP daemon |
| MobSF | Android APK analysis | Running MobSF server, commonly through Docker |
| ADB | Android tooling | Android SDK Platform Tools |

Check which engines are available:

```bash
securion doctor
securion engines info semgrep
securion setup --check
```

Install Semgrep through the setup flow after reviewing the command it displays:

```bash
securion setup semgrep --yes
```

The `--yes` flag is the explicit confirmation to proceed. SecuriON does not elevate privileges or edit `PATH` automatically.

ZAP must be running as a Java 17+ daemon, and MobSF must be running as a server. SecuriON connects to them; it does not start them. A missing engine is marked **NOT RUN** with the reason.

`securion setup --check` exits with `0` when the required setup is ready and `3` when something is missing. It can be used as a readiness check in a pipeline.

---

## Reports

Every scan is saved once. View, export, or compare the saved result without running the scan again:

```bash
securion report show <scan-id>
securion report export <scan-id> --format html
securion report export <scan-id> --format json
securion report export <scan-id> --format sarif
securion report export <scan-id> --format pdf
securion report compare <baseline-id> <current-id>
```

Reports are written to:

```text
<data-dir>/reports/<scan-id>/
```

The terminal view, HTML, JSON, SARIF, and PDF exports are generated from the same persisted scan result.

---

## Web Assessment Inputs

### Authorization Scope

The scope file records the engagement owner, purpose, expiry, approved hosts and ports, and testing limits. Start from the example:

```bash
cp config/authorized-scope.example.yaml ./authorized-scope.yaml
```

Fill in the approved values and keep the real engagement file outside version control. A web scan will not run without a scope file. Redirect destinations are checked against the approved scope before they are followed.

### Two-Account Comparison

For IDOR / BOLA / BFLA comparisons, provide two accounts that you are authorized to use:

```bash
cp config/identities.example.yaml ./identities.yaml
```

After filling in the two test identities, run:

```bash
securion web scan --url https://staging.example.test/ --scope ./authorized-scope.yaml --identities ./identities.yaml
```

Credential values are not included in reports, logs, or scan records. Response bodies are compared by hash and are not stored.

---

## Safety Boundaries

- **Scope comes first.** Web scans require an authorization file, and every redirect destination is checked against it.
- **No credential attacks.** Credential guessing, brute force, and credential stuffing are out of scope and unimplemented.
- **No destructive testing.** Denial-of-service and data-exfiltration tests are not performed. TLS verification is not weakened for client traffic.
- **No simulated results.** Missing engines produce `NOT RUN`, not a passing result.
- **No false assurance.** A clean scan means only that the checks which ran did not detect an issue. It is not a guarantee that the target is secure.

The following capabilities are not implemented and are never simulated: ZAP active scanning, authentication flows, API security testing, business-logic testing, Android runtime testing, and CVE matching for Android dependencies. These commands or checks report `NOT IMPLEMENTED` where applicable.

---

## Exit Codes

| Code | Meaning |
|---:|---|
| `0` | Clean; no findings from checks that ran |
| `1` | Findings detected |
| `2` | Invalid input |
| `3` | Missing dependency or feature not implemented |
| `4` | Engine error |
| `5` | Cancelled |
| `6` | Internal error |

Statuses are shown as words such as `DONE`, `NOT RUN`, and `ERROR`, as well as with color. Redirected output uses plain ASCII, and `--format json` remains machine-readable. A missing finding location is identified as unavailable, and a metric without a valid denominator is shown as `undefined`—not as a misleading percentage.

---

## Development & Quality Checks

Run the test suite, formatting checks, and repository push-safety check:

```bash
python -m pytest                      # engine-dependent tests may skip
python -m ruff check . && python -m ruff format .
python scripts/check_push_safety.py
```

Evaluate the scanner against the hand-labelled vulnerable/fixed corpus:

```bash
python scripts/evaluate_corpus.py
```

The evaluation reports precision, recall, F1, and false-positive rate by category. The current corpus contains twelve hand-written cases; its score is a development signal, not a general accuracy guarantee.

Contributing: [CONTRIBUTING.md](CONTRIBUTING.md)  
Security reports: [SECURITY.md](SECURITY.md)

---

## License

MIT. See [LICENSE](LICENSE). SecuriON does not bundle external engines; each engine remains subject to its own license.