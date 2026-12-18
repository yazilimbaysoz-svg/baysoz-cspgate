# baysoz-cspgate

[![CI](https://github.com/yazilimbaysoz-svg/baysoz-cspgate/actions/workflows/ci.yml/badge.svg)](https://github.com/yazilimbaysoz-svg/baysoz-cspgate/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/python-3.13%2B-3776AB)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![SARIF](https://img.shields.io/badge/output-SARIF%202.1.0-0a7ea4)](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html)

Offline Content-Security-Policy conformance and red-team bypass oracle with deterministic SARIF CI gates.

**Built by Baysöz Labs** (<baysozlabs@proton.me>) — https://github.com/yazilimbaysoz-svg

## Why

CSP is easy to ship and easy to silently weaken. Real incidents come from `unsafe-inline`/`unsafe-eval`, wildcard sources, missing `base-uri`/`object-src`/`frame-ancestors`/`form-action`, duplicate directives browsers ignore, and script allowlists that are trivially gadgetable. Teams also lack a deterministic offline gate that can fail CI on risky policy drift.

`baysoz-cspgate` parses a CSP policy and evaluates 22 explicit rules that map to real bypass and hardening signals. It runs with zero network access, zero services, and zero heavy dependencies.

## Features

- Offline CSP parser (directive normalization, duplicate detection, fallback-aware evaluation)
- 22 red-team/conformance rules covering script/style/object/base/frame/form/reporting/trusted-types risks
- Detects bypass-prone script allowlist hosts (common CDN/gadget surfaces)
- Understands nonce/hash + `unsafe-inline` / `strict-dynamic` nuance
- Output formats: `text`, `json`, `sarif` (SARIF 2.1.0)
- Configurable CI gate: `--fail-on high|medium|low|info`
- Deterministic exit codes: `0` pass, `1` findings at/above threshold, `2` usage error
- Python 3.13+ stdlib-only runtime

## Install

```bash
uv venv
uv pip install -e .
```

Or run directly from source with `uv run`:

```bash
uv run baysoz-cspgate --help
```

## Usage

```bash
# Scan an inline policy
baysoz-cspgate scan --policy "default-src 'self'; script-src 'self'"

# Scan a file (one policy per line, # comments allowed)
baysoz-cspgate scan --file policies.txt --format json

# Read from stdin
cat policy.txt | baysoz-cspgate scan --stdin --format sarif

# Fail CI on medium+ findings
baysoz-cspgate scan --file policy.txt --fail-on medium

# Write SARIF for code scanning
baysoz-cspgate scan --file policy.txt --format sarif -o cspgate.sarif

# List rules
baysoz-cspgate rules
baysoz-cspgate rules --format json
```

## Real CLI Output

### Version

```text
$ baysoz-cspgate --version
baysoz-cspgate 0.1.0 — by Baysöz Labs <baysozlabs@proton.me>
```

### Rules

```text
$ baysoz-cspgate rules
baysoz-cspgate rules (22) — Baysöz Labs <baysozlabs@proton.me>
CSP001  HIGH   Missing Content-Security-Policy
CSP002  HIGH   script-src allows unsafe-inline
CSP003  HIGH   script-src allows unsafe-eval
CSP004  HIGH   script-src allows wildcard or broad network source
CSP005  HIGH   script-src missing (no effective fallback)
CSP006  HIGH   object-src missing or overly broad
CSP007  MEDIUM base-uri missing or unsafe
CSP008  MEDIUM frame-ancestors missing or unsafe
CSP009  MEDIUM default-src missing
CSP010  MEDIUM style-src allows unsafe-inline
CSP011  MEDIUM script-src allows data: or blob:
CSP012  MEDIUM trusted-types not enforced
CSP013  LOW    upgrade-insecure-requests missing
CSP014  LOW    Duplicate directives detected
CSP015  LOW    report-uri used without report-to
CSP016  HIGH   script-src allows http: scheme
CSP017  MEDIUM overly broad host wildcard
CSP018  MEDIUM form-action missing or unsafe
CSP019  INFO   reporting not configured
CSP020  HIGH   default-src allows wildcard or none-like unsafe open posture
CSP021  LOW    frame-src/object-src legacy mismatch
CSP022  MEDIUM script-src contains overly permissive CDN/domain allowlist
```

### Scan (unsafe policy)

```text
$ baysoz-cspgate scan --policy "default-src *; script-src * 'unsafe-inline' 'unsafe-eval' http://cdn.evil.com; object-src *" --format text
baysoz-cspgate — Content-Security-Policy conformance & red-team oracle
Baysöz Labs <baysozlabs@proton.me>

Policies: 1  Findings: 13  (high=6 medium=5 low=1 info=1)  fail_on=high  exit=1

== <policy>
Policy: default-src *; script-src * 'unsafe-inline' 'unsafe-eval' http://cdn.evil.com; object-src *
  [HIGH  ] CSP002 script-src allows unsafe-inline
           directive: script-src
           evidence : * 'unsafe-inline' 'unsafe-eval' http://cdn.evil.com
           message  : script-src allows 'unsafe-inline', enabling inline script injection (XSS).
           fix      : Remove 'unsafe-inline'; use nonces or hashes for required inline scripts and adopt 'strict-dynamic' where appropriate.
  [HIGH  ] CSP003 script-src allows unsafe-eval
           directive: script-src
           evidence : * 'unsafe-inline' 'unsafe-eval' http://cdn.evil.com
           message  : script-src allows 'unsafe-eval' (or 'wasm-unsafe-eval'), enabling eval-style code execution gadgets.
           fix      : Remove 'unsafe-eval'/'wasm-unsafe-eval'; refactor code to avoid eval, Function(), setTimeout(string), and similar sinks.
  [HIGH  ] CSP004 script-src allows wildcard or broad network source
           directive: script-src
           evidence : * 'unsafe-inline' 'unsafe-eval' http://cdn.evil.com
           message  : script-src allows wildcard or broad network sources, permitting script loads from attacker-controlled origins.
           fix      : Restrict script sources to explicit trusted origins; avoid '*' and broad scheme wildcards.
  [HIGH  ] CSP006 object-src missing or overly broad
           directive: object-src
           evidence : *
           message  : object-src is not locked down to 'none'.
           fix      : Set object-src 'none' unless a specific legacy plugin origin is required.
  [HIGH  ] CSP016 script-src allows http: scheme
           directive: script-src
           evidence : * 'unsafe-inline' 'unsafe-eval' http://cdn.evil.com
           message  : script-src allows plaintext HTTP sources, exposing script loads to active network injection.
           fix      : Use https: origins only and add upgrade-insecure-requests where appropriate.
  [HIGH  ] CSP020 default-src allows wildcard or none-like unsafe open posture
           directive: default-src
           evidence : *
           message  : default-src is broadly permissive, weakening fallback protection for all fetch directives.
           fix      : Restrict default-src to 'self'/'none' and enumerate explicit sources.
  [MEDIUM] CSP007 base-uri missing or unsafe
           directive: base-uri
           evidence : <missing>
           message  : base-uri is missing; attackers can inject <base> tags to retarget relative URLs/scripts.
           fix      : Set base-uri 'self' or base-uri 'none'.
  [MEDIUM] CSP008 frame-ancestors missing or unsafe
           directive: frame-ancestors
           evidence : <missing>
           message  : frame-ancestors is missing; page may be embeddable for clickjacking (CSP layer).
           fix      : Set frame-ancestors 'none' or an explicit allowlist of trusted parent origins.
  [MEDIUM] CSP012 trusted-types not enforced
           directive: trusted-types
           evidence : <missing>
           message  : Trusted Types directives are not present; DOM XSS sinks are not constrained by CSP.
           fix      : Consider require-trusted-types-for 'script' and a trusted-types policy for DOM-XSS hardening (where supported).
  [MEDIUM] CSP017 overly broad host wildcard
           directive: script-src
           evidence : *
           message  : Wildcard host source(s) expand script trust boundary: *.
           fix      : Replace wildcard host sources with exact origins; minimize CDN surface.
  [MEDIUM] CSP018 form-action missing or unsafe
           directive: form-action
           evidence : <missing>
           message  : form-action is missing; forms may submit to arbitrary destinations.
           fix      : Set form-action 'self' or an explicit allowlist.
  [LOW   ] CSP013 upgrade-insecure-requests missing
           directive: upgrade-insecure-requests
           evidence : <missing>
           message  : upgrade-insecure-requests is not set; mixed-content may remain on HTTPS deployments.
           fix      : Add upgrade-insecure-requests when serving over HTTPS.
  [INFO  ] CSP019 reporting not configured
           directive: reporting
           evidence : <missing>
           message  : No reporting directive configured; CSP violations will be silent.
           fix      : Add report-to (and optionally report-uri for legacy) to capture violations.

FAIL: findings at or above fail-on threshold detected.
```

## Architecture

```mermaid
flowchart LR
    A[Policy string / file / stdin] --> B[parser.py]
    B --> C[Policy model]
    C --> D[rules.py\n22 deterministic rules]
    D --> E[engine.py\nScanResult + fail_on gate]
    E --> F[formatters.py]
    F --> G[text]
    F --> H[json]
    F --> I[sarif 2.1.0]
```

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for details.

## Rule philosophy

- **Deterministic**: same input => same output.
- **Evidence-first**: every finding includes directive, evidence, message, and remediation.
- **Red-team aware**: rules focus on exploit-enabling weaknesses and common bypass surfaces.
- **Not a browser**: static policy analysis; it complements (not replaces) runtime testing.

## Development

```bash
uv venv
uv pip install -e .
uv pip install pytest ruff
uv run pytest -q
uv run ruff check --select E,F,W,S,B .
uvx semgrep --config p/default --error .
```

## Security

See [SECURITY.md](SECURITY.md). Report vulnerabilities to <baysozlabs@proton.me>.

## License

MIT — see [LICENSE](LICENSE).

## Attribution

Built by **Baysöz Labs** (<baysozlabs@proton.me>).  
Project: https://github.com/yazilimbaysoz-svg/baysoz-cspgate
