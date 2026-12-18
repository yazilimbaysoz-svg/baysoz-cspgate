# Architecture — baysoz-cspgate

**By Baysöz Labs** (<baysozlabs@proton.me>)

## Overview

`baysoz-cspgate` is a single-process, offline CLI/library that parses Content-Security-Policy header values and evaluates them against a deterministic rule set. It produces human text, JSON, or SARIF 2.1.0.

```
                +-------------------+
policy string ->|  parser.py        |---> Policy (directives map)
file/stdin ---->|  (split/normalize)|          |
                +-------------------+          v
                                       +---------------+
                                       |  rules.py     |---> list[Finding]
                                       |  (22 rules)   |
                                       +---------------+
                                               |
                                               v
                +-------------------+   +---------------+
                | formatters.py     |<--|  engine.py    |
                | text/json/sarif   |   | scan/orchestr |
                +-------------------+   +---------------+
                         |
                         v
                    stdout / file / exit code
```

## Modules

- `model.py` — core types: `Severity`, `Finding`, `Policy`. `Policy.effective()` implements CSP fallback (e.g. `script-src` falls back to `default-src` for fetch directives).
- `parser.py` — parses CSP strings into `Policy`. Keeps first occurrence per directive name (CSP behavior) and exposes raw name order for duplicate detection.
- `normalize.py` — helpers for source-expression classification (nonce/hash/keyword/scheme/host/wildcard/bypass-prone host matching).
- `rules.py` — declarative rule definitions (`RULE_DEFS`) and `analyze(policy)` which emits `Finding` objects. Rules are deterministic and side-effect free.
- `engine.py` — `scan_text`/`scan_file` orchestration, result model, severity threshold (`fail_on`) to exit code mapping.
- `sarif.py` — SARIF 2.1.0 emission with rule catalog and result locations.
- `formatters.py` — text/json/sarif rendering.
- `cli.py` — argparse CLI (`scan`, `rules`), `--version`, file/stdin/policy inputs.

## Data Flow

1. Input is read (inline string, file, or stdin). Multiple lines = multiple policies.
2. Each line is parsed into a `Policy` (ordered directives, lowercased names).
3. `analyze()` runs rule checks and returns sorted findings (severity desc, rule id, directive, evidence).
4. `ScanResult` aggregates reports, computes counts and exit code based on `--fail-on`.
5. Formatter renders output; CLI writes to stdout or file.

## Severity / Exit Codes

- `high|medium|low|info` severities.
- `--fail-on` (default `high`): exit `1` if any finding severity >= threshold; else `0`.
- Usage/input errors exit `2`.

## Trust Boundaries

- Input is untrusted text. Parser is defensive (no eval, no network, no shell).
- No external dependencies; only Python stdlib.
- Output is deterministic for the same input.

## Extensibility

- Add rules by appending to `RULE_DEFS` and implementing the check in `analyze()`.
- New output formats can be added in `formatters.py`.
- Future: HTML header extraction, policy diff mode, baseline waiver file (signed/offline).
