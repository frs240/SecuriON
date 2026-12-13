# SecuriON V2.1 Update

V2.1 extends the V2 blueprint with GitHub-first installation and a cross-platform setup/engine-management specification.

## Added
- `docs/V2_GITHUB_DISTRIBUTION_AND_ENGINE_MANAGER.md`
- `V2_1_MASTER_PROMPT_ID.md`

## Clarified
- V1's setup/doctor concept is not proof of automatic engine downloading.
- SecuriON installation and external engine installation are separate.
- Compatible engines already present on the computer must be detected and reused.
- Only missing/incompatible engines should be offered for installation.
- No npm, manual ZIP download, silent downloads, or third-party account registration in the standard install path.
- ADB is a device bridge, not a vulnerability scanner.

## Status
Documentation/specification only. This update does not implement installer code in the SecuriON repository.
