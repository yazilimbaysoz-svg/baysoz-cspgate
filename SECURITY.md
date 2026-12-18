# Security Policy

**Project:** baysoz-cspgate  
**Maintainer:** Baysöz Labs (<baysozlabs@proton.me>)

## Supported Versions

| Version | Supported |
|---|---|
| 0.1.x | Yes |

## Reporting a Vulnerability

Report security issues privately to **Baysöz Labs** at <baysozlabs@proton.me>.
Include:

- affected version (`baysoz-cspgate --version`)
- reproduction input (policy string or file)
- expected vs actual behavior
- impact assessment

We will acknowledge reports and work on a fix. Please do not open public issues for exploitable vulnerabilities before a fix is available.

## Security Model

- The tool is offline and makes no network requests.
- Inputs are treated as untrusted; parsing uses stdlib string handling only.
- No `eval`, no shell execution, no deserialization of untrusted binary formats.
- Dependencies: Python stdlib only (dev deps: pytest/ruff for testing/linting).
- SARIF/JSON/text outputs are derived deterministically from input.

## Supply Chain

- Pin/verify releases via GitHub tags and source.
- CI runs `ruff` and `semgrep --config p/default --error` gates.
- Package metadata attributes Baysöz Labs as author/maintainer.
