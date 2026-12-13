# Standards and Official References

Use versioned references in implementation and reports. Re-check the official project pages before each release because standards and test identifiers evolve.

## OWASP
- OWASP ASVS 5.0.0 (stable reference for web application verification): https://asvs.owasp.org/
- OWASP Web Security Testing Guide: https://owasp.org/www-project-web-security-testing-guide/
- OWASP API Security Top 10: https://owasp.org/www-project-api-security/
- OWASP Mobile Application Security project (MASVS, MASWE, MASTG): https://mas.owasp.org/
- OWASP MASTG: https://mas.owasp.org/MASTG/
- OWASP MASVS: https://mas.owasp.org/MASVS/

## Tool documentation
- OWASP ZAP: https://www.zaproxy.org/docs/
- MobSF: https://mobsf.github.io/docs/
- JADX: https://github.com/skylot/jadx
- Android Debug Bridge: https://developer.android.com/tools/adb
- Android security best practices: https://developer.android.com/privacy-and-security/security-best-practices

## Candidate code/dependency tooling
- Semgrep: https://semgrep.dev/docs/
- CodeQL: https://codeql.github.com/docs/
- Gitleaks: https://github.com/gitleaks/gitleaks
- OSV-Scanner: https://google.github.io/osv-scanner/
- pip-audit: https://github.com/pypa/pip-audit

## Notes
- OWASP ASVS 5.0.0 is the stable release identified by the official project pages at the time this blueprint was prepared.
- OWASP MASTG 2.0.0 is the stable refactored guide release identified by the official OWASP project release page at the time this blueprint was prepared.
- Standards mapping must include exact version and requirement/test ID where possible. Do not invent OWASP identifiers.
- Third-party tool names are candidates, not a final dependency decision. Check license, platform support, maintenance, output format, and installation requirements before adopting.
