# Changelog

All notable changes to this project will be documented in this file.

## [0.1.0] - 2026-12-18

### Added
- Initial release of `baysoz-cspgate` by Baysöz Labs (<baysozlabs@proton.me>).
- Offline CSP parser with directive normalization and duplicate detection.
- 22-rule conformance/red-team analyzer (unsafe-inline/eval, wildcards, missing base-uri/object-src/frame-ancestors/form-action, bypass-prone hosts, reporting/trusted-types signals).
- CLI commands: `scan` and `rules`.
- Output formats: text, JSON, SARIF 2.1.0.
- `--fail-on` severity gating for CI.
- Pytest suite, Ruff config, Semgrep-compatible clean code, GitHub Actions CI.
