# Changelog

All notable changes to this project are documented in this file.

## [0.1.0] - 2026-02-20

### Added

- Structured verification error model with stable `error_code` values.
- Strict archive file reconciliation against `manifest.file_hashes`.
- `evidence_scope` consistency verification.
- Strict anchor record validation for required IDs.
- CLI support for `--version` and `--output {text,json}`.
- OSS governance and documentation baseline:
  - `LICENSE`, `NOTICE`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `SECURITY.md`
  - docs under `docs/`
  - GitHub issue/PR templates
  - CI workflow for lint and tests

### Changed

- CLI `--json` retained as a legacy alias to `--output json`.
- Failure output now includes machine-readable `error_code` and `errors`.

### Testing

- Added tests for:
  - undeclared archive files
  - malformed anchor records
  - evidence scope mismatch
  - CLI version/output/exit-code behavior
