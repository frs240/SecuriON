# Engine setup matrix

Which engines SecuriON can drive, what each needs, where it comes from, and what
happens when it is absent. Verified against the versions in the "tested" column on
Windows 11 unless stated otherwise.

SecuriON **detects** all six and **installs one** (Semgrep, through pip, after showing
the plan and only with `--yes`). The rest are separate tools distributed as release
binaries or services: `securion setup <engine>` refuses them with their official source
rather than half-building a downloader. An absent engine is recorded as `NOT RUN`, never
as a pass.

```bash
securion engines list            # detect; installs nothing
securion engines info semgrep    # requirements, install method, official source
securion setup --check           # exit 3 if something required is missing
securion setup semgrep           # show the pip plan; installs nothing
securion setup semgrep --yes     # install, then detect again to verify
```

## Matrix

| Engine | Capability | Install source | Prerequisite | Tested version | Absent behaviour |
| --- | --- | --- | --- | --- | --- |
| Semgrep | SAST for Python, Java, Kotlin | `securion setup semgrep --yes`, or the official binary | Python 3.9+ for the pip route | 1.189.0 | `NOT RUN`; `code scan --checks sast` exits 3 |
| SecuriON secrets scanner | Credential detection | bundled with SecuriON | none | 1.0.0 (in-package) | never absent |
| pip-audit | Dependency advisories (SCA) | `python -m pip install pip-audit` | network for the advisory lookup, opt-in per run via `--allow-advisory-network` | 2.10.1 | `NOT RUN` with the consent requirement stated |
| SecuriON passive HTTP checks | Headers, cookies, disclosure | bundled with SecuriON | none | 1.0.0 (in-package) | never absent |
| OWASP ZAP | Passive web DAST | Official ZAP distribution; needs a JRE | Java 17+; ZAP run separately as a daemon on loopback | 2.17.1 on Java 21 | `NOT RUN`; `--adapters zap` reports the daemon unreachable |
| SecuriON Android manifest | APK manifest, permissions, exported components | bundled with SecuriON | none (built-in binary-XML parser) | 1.0.0 (in-package) | never absent |
| SecuriON Android source rules | Java/Kotlin Android anti-patterns | bundled with SecuriON | Semgrep | 1.0.0 rules via Semgrep 1.189.0 | `NOT RUN` when Semgrep is absent |
| MobSF | Deeper APK analysis (DEX, resources) | Official MobSF, typically in Docker | a running MobSF instance; loopback by default | 4.7.1 (API shape; no instance running here, so engine tests skip) | `NOT RUN`; `--mobsf` reports the server unreachable |
| ADB | Android device bridge | Android SDK Platform Tools | a device or emulator; **not a vulnerability scanner** | not integrated | `NOT IMPLEMENTED`; `mobile runtime` exits 3 |

## Notes that matter for a release

- **ZAP needs Java 17 or newer.** A host with Java 8 will fail at ZAP startup, not at
  SecuriON. ZAP's launcher uses `java` from `PATH`; SecuriON does not choose a JRE for
  it. The passive adapter was verified by invoking ZAP's jar with a Java 21 runtime.
- **MobSF downloads JADX on its own first run.** SecuriON never fetches it, and does
  not bundle a decompiler.
- **ADB is a bridge, not a scanner.** Any finding from device observation is attributed
  to the check that identified it, never to ADB.
- **Gitleaks and OSV-Scanner are not used** (ADR-016 and ADR-017). Secret detection is
  built in so redaction happens at the source and no secret can reach a raw artifact;
  dependency analysis uses pip-audit, which covers Python only.
- Rust and Go toolchains are not required by anything SecuriON runs.

## What a missing engine looks like

Real output, from an installed SecuriON with no Semgrep on `PATH`:

```
$ securion code scan --path ./repo --adapters semgrep
... (adapter table: semgrep | NOT RUN | ... semgrep not found: executable not found on PATH)

Limitations
  - semgrep: not run - semgrep not found: executable not found on PATH: semgrep
  - No engine ran: every selected adapter was unavailable or skipped.

No findings detected by the checks executed does not prove the target is
secure.

$ echo $?
3
```

Exit `3` is `MISSING_DEPENDENCY`: install something. Exit `4` is reserved for an engine
that ran and failed. The scan record keeps the `NOT RUN` run and the reason, and the
report prints it as a limitation, so an empty result is never presented as a clean one.
