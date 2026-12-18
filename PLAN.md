# Plan — baysoz-cspgate

**By Baysöz Labs** (<baysozlabs@proton.me>)

## Goal

Deliver a production-grade, offline CSP conformance and red-team bypass oracle CLI/library with deterministic SARIF CI gates.

## Delivered (v0.1.0)

- [x] Market research and scope definition
- [x] CSP parser with directive normalization and duplicate detection
- [x] 22-rule analyzer covering script/style/object/base-uri/frame-ancestors/form-action/reporting/trusted-types/bypass-prone allowlists
- [x] `scan` command (inline/file/stdin), `rules` command
- [x] Text/JSON/SARIF 2.1.0 outputs
- [x] `--fail-on` severity gate and deterministic exit codes
- [x] Pytest suite (parser, rules, engine, CLI, formatters)
- [x] Ruff + Semgrep clean
- [x] CI workflow, docs, MIT license, Baysöz Labs attribution

## Next (v0.2+)

- [ ] Parse CSP from HTTP response headers / HAR files offline
- [ ] HTML `<meta http-equiv="Content-Security-Policy">` extraction
- [ ] Policy diff mode (`--baseline`) with SARIF diff annotations
- [ ] Signed waiver/baseline file for controlled exceptions
- [ ] Optional CSP3 nonce/hash length validation
- [ ] `report-to` endpoint schema cross-check (when JSON config provided)
- [ ] Rule profiles (strict-web, api-only, legacy-compat)
