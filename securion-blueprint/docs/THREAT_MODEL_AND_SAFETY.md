# Threat Model and Safety Requirements

## 1. Assets to protect

- User source code, APKs, configuration, and test artifacts.
- Authorization/scope records.
- API credentials and test accounts.
- Scanner output and evidence.
- Local database and report files.
- Integrity of SecuriON installation and updates.

## 2. Trust boundaries

- CLI user input -> parser/configuration.
- SecuriON -> external scanner process.
- SecuriON -> target network.
- SecuriON -> Android device/emulator through ADB.
- Untrusted source/archive/APK -> parser/decompiler.
- Finding/evidence data -> HTML/PDF report.
- Local machine -> optional vulnerability advisory services.

## 3. Main threats and controls

| Threat | Control |
|---|---|
| Unauthorized target scan | Explicit authorization, exact scope, expiry, allowlist |
| Scope bypass via redirect | Revalidate every redirect and destination |
| DNS rebinding/out-of-scope resolution | Validate DNS resolution and connection destination |
| Excessive requests/service disruption | Conservative rate, concurrency, request and duration limits |
| Destructive test behavior | No DoS, brute force, destructive, or exfiltration tests |
| Malicious source/archive/APK | Size limits, path traversal defense, isolated parsing, no project-code execution |
| Malicious scanner output | Schema validation, output escaping, size limits |
| Secret leakage | Redaction, minimal evidence, no secret echo |
| Command injection | subprocess argument arrays, shell=False, executable allowlist |
| HTML injection in report | Context-aware escaping and no remote scripts |
| Tool supply-chain compromise | Official sources, version pinning, hashes/signatures where available |
| Device data exposure | Explicit device selection, dedicated emulator/test device, minimal permissions |
| Accidental external upload | Local-first; explicit opt-in for remote services |
| False assurance | Clear coverage, status, confidence, and limitation statements |

## 4. Safety profiles

- `static`: no network calls to target; local parsing only.
- `passive`: bounded observation; no mutation payloads.
- `standard`: active tests only after authorization, scope confirmation, and configured budgets.
- `custom`: never bypasses global safety controls.

Do not include brute-force, credential-stuffing, denial-of-service, destructive file operations, persistence, exploit chaining, or data exfiltration functionality.

## 5. Data handling

- Local-first storage.
- Evidence directory permissions restricted to current user where supported.
- Redact Authorization, Cookie, Set-Cookie, password, token, secret, private key, and configurable sensitive fields.
- Do not save complete request/response bodies by default.
- Provide deletion/export controls.
- Document retention policy.
- No telemetry by default.

## 6. Responsible use

The user must own the target or hold explicit authorization. For academic testing, use local intentionally vulnerable labs or isolated staging environments. The tool must display the target and scope before active testing and provide cancellation.
