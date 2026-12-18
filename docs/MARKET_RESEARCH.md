# Market Research — baysoz-cspgate

**By Baysöz Labs** (<baysozlabs@proton.me>)  
**Date:** 2026-12-18  
**Division:** appsec-redteam

## Problem

Content-Security-Policy (CSP) is one of the few browser-enforced controls that can materially reduce XSS blast radius, clickjacking, and exfiltration. In practice, CSP deployments are frequently:

- **Permissive by accident**: `unsafe-inline`, `unsafe-eval`, wildcard sources, or missing `object-src`/`base-uri` leave exploitable gaps.
- **Semantically confusing**: directive fallback rules (e.g. `default-src` vs `script-src`), duplicate directives, and nonce/hash interactions cause teams to believe a policy is strict when browsers treat it differently.
- **Bypass-prone by allowlist**: common CDNs and JSONP-capable hosts in `script-src` are routinely used in real-world CSP bypass chains.
- **Un-gated in CI**: policies drift across environments and releases with no deterministic, reviewable signal.

Ecosystem signals (2026): active issues across major projects continue to request CSP hardening and CI enforcement (e.g. "drop `unsafe-inline` from script-src", "add post-build HTML and CSP compatibility gate", "tighten CSP inline-style policy"). Red-team teams need a fast offline oracle that turns a policy string into actionable findings and CI gates, without standing up a browser or SaaS scanner.

## Existing Landscape

| Tool | Stars | Lang | Gap |
|---|---:|---|---|
| `spatie/laravel-csp` | ~870 | PHP | Framework middleware, not a cross-stack audit/gate CLI |
| `mozilla/django-csp` | ~626 | Python | Framework integration, no red-team rule corpus / SARIF CI gate |
| `s0md3v/Corsy` / CORS scanners | 1500+ | Python | CORS focus, not CSP conformance |
| `CSPBypass.com` (renniepak/CSPBypass) | ~737 | JS | Curated bypass techniques, not deterministic local policy auditor / CI gate |
| `google/csp-evaluator` (web) | widely used | TS | Excellent web evaluator, but not a Python CLI with SARIF 2.1.0 CI gates and offline deterministic batch workflow |
| `sampsonc/csp_toolkit` | ~14 | mixed | Small, limited adoption; no established SARIF-first CI contract for this workspace's needs |

**Gap:** there is no lightweight, offline, Python 3.13+ CSP *conformance + red-team bypass* oracle in this Baysöz Labs portfolio that emits deterministic text/JSON/SARIF 2.1.0, runs in CI with zero services, and is purpose-built for appsec red teams to gate policy regressions.

## Why baysoz-cspgate

- **Offline & deterministic**: pure parsing + rule evaluation, no network calls, no browser, stable output.
- **Red-team oriented**: flags real bypass classes (`unsafe-inline` without confinement, `unsafe-eval`, wildcard/script gadgets, broad CDNs, missing `base-uri`/`object-src`/`frame-ancestors`/`form-action`, HTTP sources, duplicate directives).
- **CI-native**: SARIF 2.1.0 output for code scanning / PR annotations, configurable `--fail-on` severity, machine-readable JSON.
- **Complements existing portfolio**: fits the Baysöz Labs "offline oracle + SARIF gate" pattern (like `baysoz-hostcanon`, `baysoz-originbound`, `baysoz-cookiecanon`) but targets CSP, a distinct and high-impact control plane.

## Target Users

- AppSec engineers gating CSP headers in CI.
- Red teams quickly assessing CSP strength during assessments.
- Platform teams enforcing baseline security headers across services.
- Developers validating policy changes before rollout.

## Differentiators

1. 22 explicit rules mapped to concrete bypass/remediation guidance.
2. Understands CSP3-relevant nuances: nonce/hash interaction with `unsafe-inline`, `strict-dynamic` context, `default-src` fallback.
3. Detects duplicate directives (a common footgun browsers silently ignore).
4. Flags bypass-prone script allowlist hosts (CDN/gadget risk) as a red-team signal.
5. Zero dependencies, single-command install, deterministic SARIF 2.1.0.

## Risk / Scope

- Static policy analysis only; it does not prove exploitability in a specific page context. Findings are evidence-based risk signals.
- No HTML parsing in v0.1 (policy strings/headers are the input). HTML extraction can be layered later.
- Rule set is intentionally conservative and explainable; false positives are preferable to silent misses for a gate.
