from __future__ import annotations

from dataclasses import dataclass

from .model import Finding, Policy, Severity, SEVERITY_ORDER
from .normalize import is_broad_scheme, is_hash, is_nonce, matches_any_network
from .parser import directive_names_in_order


@dataclass(frozen=True, slots=True)
class RuleDef:
    rule_id: str
    severity: Severity
    title: str
    description: str


RULE_DEFS: list[RuleDef] = [
    RuleDef("CSP001", Severity.HIGH, "Missing Content-Security-Policy", "No CSP directives were provided."),
    RuleDef("CSP002", Severity.HIGH, "script-src allows unsafe-inline", "Inline script execution is allowed without nonce/hash confinement."),
    RuleDef("CSP003", Severity.HIGH, "script-src allows unsafe-eval", "Eval-like script execution is allowed."),
    RuleDef("CSP004", Severity.HIGH, "script-src allows wildcard or broad network source", "Script source allows arbitrary network origins."),
    RuleDef("CSP005", Severity.HIGH, "script-src missing (no effective fallback)", "No script-src and no default-src to constrain scripts."),
    RuleDef("CSP006", Severity.HIGH, "object-src missing or overly broad", "Plugins/object embedding not constrained; enables legacy injection gadgets."),
    RuleDef("CSP007", Severity.MEDIUM, "base-uri missing or unsafe", "Missing base-uri allows base-tag hijacking for relative URL resolution."),
    RuleDef("CSP008", Severity.MEDIUM, "frame-ancestors missing or unsafe", "Clickjacking protection via CSP is missing or too permissive."),
    RuleDef("CSP009", Severity.MEDIUM, "default-src missing", "No default-src fallback; many fetch directives become unconstrained."),
    RuleDef("CSP010", Severity.MEDIUM, "style-src allows unsafe-inline", "Inline styles are allowed; increases CSS injection surface."),
    RuleDef("CSP011", Severity.MEDIUM, "script-src allows data: or blob:", "data:/blob: script sources enable XSS gadget execution."),
    RuleDef("CSP012", Severity.MEDIUM, "trusted-types not enforced", "DOM XSS sinks are not constrained by Trusted Types."),
    RuleDef("CSP013", Severity.LOW, "upgrade-insecure-requests missing", "Mixed-content upgrade directive absent on HTTPS-oriented policy."),
    RuleDef("CSP014", Severity.LOW, "Duplicate directives detected", "Duplicate CSP directives; browsers ignore subsequent ones causing confusion."),
    RuleDef("CSP015", Severity.LOW, "report-uri used without report-to", "Legacy reporting only; no Reporting API endpoint configured."),
    RuleDef("CSP016", Severity.HIGH, "script-src allows http: scheme", "Scripts may be loaded over plaintext HTTP."),
    RuleDef("CSP017", Severity.MEDIUM, "overly broad host wildcard", "Wildcard host source expands trust to many subdomains/hosts."),
    RuleDef("CSP018", Severity.MEDIUM, "form-action missing or unsafe", "Form submissions not constrained; enables exfiltration via form hijack."),
    RuleDef("CSP019", Severity.INFO, "reporting not configured", "No report-to or report-uri directive present."),
    RuleDef("CSP020", Severity.HIGH, "default-src allows wildcard or none-like unsafe open posture", "Default fallback is dangerously permissive."),
    RuleDef("CSP021", Severity.LOW, "frame-src/object-src legacy mismatch", "Legacy directives present without coherent modern equivalents."),
    RuleDef("CSP022", Severity.MEDIUM, "script-src contains overly permissive CDN/domain allowlist", "Known-bypass-prone script hosts allowed."),
]

RULE_INDEX = {r.rule_id: r for r in RULE_DEFS}

# Domains / host patterns that are commonly abusable for script gadget bypasses
# (JSONP endpoints, open redirects serving JS, user-content hosting, etc.)
BYPASS_PRONE_HOST_FRAGMENTS = {
    "cdnjs.cloudflare.com",  # hosts angular, etc. gadgets historically; allowed sometimes but risky
    "cdn.jsdelivr.net",
    "unpkg.com",
    "rawgit.com",
    "raw.githubusercontent.com",
    "gist.githubusercontent.com",
    "github.io",
    "googleapis.com",
    "ajax.googleapis.com",
    "www.google.com",
    "accounts.google.com",
    "storage.googleapis.com",
    "s3.amazonaws.com",
    "cdnjs.com",
    "code.jquery.com",
    "cdn.bootcss.com",
    "*.amazonaws.com",
}


def _add(findings: list[Finding], rule_id: str, directive: str, evidence: str, message: str,
         remediation: str, severity: Severity | None = None) -> None:
    rd = RULE_INDEX[rule_id]
    sev = severity or rd.severity
    findings.append(Finding(
        rule_id=rule_id,
        severity=sev,
        title=rd.title,
        message=message,
        directive=directive,
        evidence=evidence,
        remediation=remediation,
    ))


def _has_none(values: list[str]) -> bool:
    return any(v.lower() == "'none'" for v in values)


def _has_unsafe_inline(values: list[str]) -> bool:
    return any(v.lower() == "'unsafe-inline'" for v in values)


def _has_unsafe_eval(values: list[str]) -> bool:
    lowered = {v.lower() for v in values}
    return "'unsafe-eval'" in lowered or "'wasm-unsafe-eval'" in lowered


def _has_strict_dynamic(values: list[str]) -> bool:
    return any(v.lower() == "'strict-dynamic'" for v in values)


def _has_nonce_or_hash(values: list[str]) -> bool:
    return any(is_nonce(v) or is_hash(v) for v in values)


def _is_any_wildcard(values: list[str]) -> bool:
    return any(matches_any_network(v) or v.strip() == "*" for v in values)


def _has_data_or_blob(values: list[str]) -> bool:
    lowered = {v.lower() for v in values}
    return "data:" in lowered or "blob:" in lowered


def _has_http_scheme(values: list[str]) -> bool:
    lowered = {v.lower() for v in values}
    return "http:" in lowered or any(v.lower().startswith("http://") for v in values)


def _host_like(values: list[str]) -> list[str]:
    out = []
    for v in values:
        lv = v.lower()
        if lv in {"'self'", "'none'", "'strict-dynamic'", "'unsafe-inline'", "'unsafe-eval'",
                  "'wasm-unsafe-eval'", "'report-sample'", "'unsafe-hashes'"}:
            continue
        if is_nonce(v) or is_hash(v) or is_broad_scheme(v):
            continue
        out.append(v)
    return out


def _is_broad_host_wildcard(expr: str) -> bool:
    e = expr.strip().lower()
    if e == "*":
        return True
    if e.startswith("https://*.") or e.startswith("http://*.") or e.startswith("*."):
        # any leading wildcard host is risky
        host = e.split("://", 1)[-1].split("/", 1)[0]
        if host.startswith("*."):
            return True
    return False


def _bypass_prone_hits(values: list[str]) -> list[str]:
    hits: list[str] = []
    for v in values:
        lv = v.lower()
        host = lv
        if "://" in host:
            host = host.split("://", 1)[1]
        host = host.split("/")[0].split(":")[0]
        for frag in BYPASS_PRONE_HOST_FRAGMENTS:
            if frag.startswith("*."):
                suffix = frag[1:]  # .amazonaws.com
                if host.endswith(suffix) or host == suffix.lstrip("."):
                    hits.append(v)
                    break
            else:
                if host == frag or host.endswith("." + frag):
                    hits.append(v)
                    break
    return hits


def analyze(policy: Policy) -> list[Finding]:
    findings: list[Finding] = []
    raw = policy.raw.strip()

    if not raw or not policy.directives:
        _add(findings, "CSP001", "policy", raw or "<empty>",
             "Policy is empty or missing; browser enforces no CSP restrictions.",
             "Define a Content-Security-Policy with at least default-src/script-src/object-src/base-uri.")
        return findings

    # Duplicate directives
    names = directive_names_in_order(raw)
    seen: set[str] = set()
    dupes: list[str] = []
    for n in names:
        if n in seen and n not in dupes:
            dupes.append(n)
        seen.add(n)
    if dupes:
        _add(findings, "CSP014", ", ".join(dupes), ", ".join(dupes),
             f"Duplicate directive(s) detected: {', '.join(dupes)}. Browsers ignore duplicates, which can hide intended policy.",
             "Keep a single occurrence of each directive; merge source expressions intentionally.")

    # default-src
    default_src = policy.get("default-src")
    if default_src is None:
        _add(findings, "CSP009", "default-src", "<missing>",
             "default-src is not defined; missing fetch directives fall back to unrestricted behavior.",
             "Set default-src to 'none' or 'self' and explicitly allow required sources per directive.")
    else:
        if _is_any_wildcard(default_src) and not _has_none(default_src):
            _add(findings, "CSP020", "default-src", " ".join(default_src),
                 "default-src is broadly permissive, weakening fallback protection for all fetch directives.",
                 "Restrict default-src to 'self'/'none' and enumerate explicit sources.")

    # script-src / effective script-src
    script_src = policy.get("script-src")
    effective_script = policy.effective("script-src")
    if script_src is None and default_src is None:
        _add(findings, "CSP005", "script-src", "<missing>",
             "No script-src and no default-src; scripts can be loaded from any origin and inline scripts may execute depending on context.",
             "Define script-src (or at minimum default-src) with restrictive sources; prefer nonce/hash-based script policies.")
    # evaluate effective script policy if present
    if effective_script is not None:
        directive_name = "script-src" if script_src is not None else "default-src"
        vals = effective_script
        has_nonce_or_hash = _has_nonce_or_hash(vals)
        strict_dynamic = _has_strict_dynamic(vals)

        if _has_unsafe_inline(vals):
            # unsafe-inline is ignored by browsers when nonce/hash is present in script-src,
            # but it's still bad hygiene and breaks backward-compat reasoning; flag unless strict-dynamic+nonce/hash
            if has_nonce_or_hash or strict_dynamic:
                _add(findings, "CSP002", directive_name, " ".join(vals),
                     "'unsafe-inline' is present alongside nonce/hash or strict-dynamic; modern browsers ignore it but it weakens legacy fallback and signals confused policy.",
                     "Remove 'unsafe-inline' when using nonces/hashes with strict-dynamic, or keep a deliberate legacy-only fallback in a separate policy layer.",
                     severity=Severity.LOW)
            else:
                _add(findings, "CSP002", directive_name, " ".join(vals),
                     "script-src allows 'unsafe-inline', enabling inline script injection (XSS).",
                     "Remove 'unsafe-inline'; use nonces or hashes for required inline scripts and adopt 'strict-dynamic' where appropriate.")

        if _has_unsafe_eval(vals):
            _add(findings, "CSP003", directive_name, " ".join(vals),
                 "script-src allows 'unsafe-eval' (or 'wasm-unsafe-eval'), enabling eval-style code execution gadgets.",
                 "Remove 'unsafe-eval'/'wasm-unsafe-eval'; refactor code to avoid eval, Function(), setTimeout(string), and similar sinks.")

        if _is_any_wildcard(vals) and not _has_none(vals):
            _add(findings, "CSP004", directive_name, " ".join(vals),
                 "script-src allows wildcard or broad network sources, permitting script loads from attacker-controlled origins.",
                 "Restrict script sources to explicit trusted origins; avoid '*' and broad scheme wildcards.")

        if _has_http_scheme(vals):
            _add(findings, "CSP016", directive_name, " ".join(vals),
                 "script-src allows plaintext HTTP sources, exposing script loads to active network injection.",
                 "Use https: origins only and add upgrade-insecure-requests where appropriate.")

        if _has_data_or_blob(vals) and not strict_dynamic:
            _add(findings, "CSP011", directive_name, " ".join(vals),
                 "script-src allows data: or blob: sources, which can turn script gadgets into executable XSS payloads.",
                 "Remove data:/blob: from script-src; serve scripts from trusted https origins or use nonces/hashes.")

        # broad host wildcards
        wildcard_hits = [v for v in vals if _is_broad_host_wildcard(v)]
        if wildcard_hits:
            _add(findings, "CSP017", directive_name, " ".join(wildcard_hits),
                 f"Wildcard host source(s) expand script trust boundary: {', '.join(wildcard_hits)}.",
                 "Replace wildcard host sources with exact origins; minimize CDN surface.")

        # bypass-prone allowlist
        bypass_hits = _bypass_prone_hits(vals)
        if bypass_hits and not strict_dynamic:
            _add(findings, "CSP022", directive_name, " ".join(bypass_hits),
                 f"Script allowlist includes domains commonly abused for CSP bypass gadgets: {', '.join(bypass_hits)}.",
                 "Remove bypass-prone hosts from script-src; prefer self-hosted scripts with nonces/hashes and strict-dynamic.")

    # object-src
    obj = policy.get("object-src")
    effective_obj = policy.effective("object-src")
    if obj is None and default_src is None:
        _add(findings, "CSP006", "object-src", "<missing>",
             "object-src is missing with no default-src fallback; plugins/objects may load arbitrary content.",
             "Set object-src 'none' (recommended unless explicitly required).")
    elif effective_obj is not None:
        if not _has_none(effective_obj) and (_is_any_wildcard(effective_obj) or len(_host_like(effective_obj)) > 0
                                              or "data:" in {v.lower() for v in effective_obj}):
            # overly broad if not strictly none
            if not (len(effective_obj) == 1 and effective_obj[0].lower() == "'none'"):
                _add(findings, "CSP006", "object-src" if obj is not None else "default-src",
                     " ".join(effective_obj),
                     "object-src is not locked down to 'none'.",
                     "Set object-src 'none' unless a specific legacy plugin origin is required.")

    # base-uri
    base_uri = policy.get("base-uri")
    if base_uri is None:
        _add(findings, "CSP007", "base-uri", "<missing>",
             "base-uri is missing; attackers can inject <base> tags to retarget relative URLs/scripts.",
             "Set base-uri 'self' or base-uri 'none'.")
    else:
        if _is_any_wildcard(base_uri) or not (_has_none(base_uri) or base_uri == ["'self'"] or
                                               (len(base_uri) == 1 and base_uri[0].lower() not in {"*", "http:", "https:", "data:"})):
            # flag if wildcard/broad
            if _is_any_wildcard(base_uri) or "data:" in {v.lower() for v in base_uri}:
                _add(findings, "CSP007", "base-uri", " ".join(base_uri),
                     "base-uri is overly permissive.",
                     "Set base-uri 'self' or 'none'.")

    # frame-ancestors
    fa = policy.get("frame-ancestors")
    if fa is None:
        _add(findings, "CSP008", "frame-ancestors", "<missing>",
             "frame-ancestors is missing; page may be embeddable for clickjacking (CSP layer).",
             "Set frame-ancestors 'none' or an explicit allowlist of trusted parent origins.")
    else:
        if _is_any_wildcard(fa) or any(v.lower() in {"http:", "https:"} for v in fa):
            _add(findings, "CSP008", "frame-ancestors", " ".join(fa),
                 "frame-ancestors is overly permissive.",
                 "Restrict frame-ancestors to 'none' or explicit trusted origins.")

    # style-src unsafe-inline
    style = policy.effective("style-src")
    if style is not None and _has_unsafe_inline(style):
        # If nonce/hash present, severity lower
        if _has_nonce_or_hash(style):
            sev = Severity.LOW
        else:
            sev = Severity.MEDIUM
        _add(findings, "CSP010", "style-src" if policy.has("style-src") else "default-src",
             " ".join(style),
             "style-src allows 'unsafe-inline', enabling inline style injection and potential UI redress/data exfil vectors.",
             "Prefer nonces/hashes for inline styles or external stylesheets; remove 'unsafe-inline' where feasible.",
             severity=sev)

    # trusted-types
    if not policy.has("require-trusted-types-for") and not policy.has("trusted-types"):
        _add(findings, "CSP012", "trusted-types", "<missing>",
             "Trusted Types directives are not present; DOM XSS sinks are not constrained by CSP.",
             "Consider require-trusted-types-for 'script' and a trusted-types policy for DOM-XSS hardening (where supported).")

    # upgrade-insecure-requests
    if not policy.has("upgrade-insecure-requests"):
        _add(findings, "CSP013", "upgrade-insecure-requests", "<missing>",
             "upgrade-insecure-requests is not set; mixed-content may remain on HTTPS deployments.",
             "Add upgrade-insecure-requests when serving over HTTPS.")

    # reporting
    has_report_to = policy.has("report-to")
    has_report_uri = policy.has("report-uri")
    if not has_report_to and not has_report_uri:
        _add(findings, "CSP019", "reporting", "<missing>",
             "No reporting directive configured; CSP violations will be silent.",
             "Add report-to (and optionally report-uri for legacy) to capture violations.")
    elif has_report_uri and not has_report_to:
        _add(findings, "CSP015", "report-uri", " ".join(policy.get("report-uri") or []),
             "Only legacy report-uri is configured; modern browsers prefer the Reporting API (report-to).",
             "Configure report-to with a Reporting-Endpoints header and keep report-uri for backward compatibility if needed.")

    # form-action
    form_action = policy.get("form-action")
    if form_action is None:
        # form-action does NOT fall back to default-src; missing means unrestricted
        _add(findings, "CSP018", "form-action", "<missing>",
             "form-action is missing; forms may submit to arbitrary destinations.",
             "Set form-action 'self' or an explicit allowlist.")
    else:
        if _is_any_wildcard(form_action) and not _has_none(form_action):
            _add(findings, "CSP018", "form-action", " ".join(form_action),
                 "form-action is overly permissive.",
                 "Restrict form-action to 'self' or explicit trusted endpoints.")

    # frame-src / child-src legacy note
    if policy.has("frame-src") and not policy.has("child-src"):
        # informational only when frame-ancestors exists? No - just note legacy shape
        pass
    if policy.has("child-src") and not policy.has("frame-src") and not policy.has("worker-src"):
        _add(findings, "CSP021", "child-src", " ".join(policy.get("child-src") or []),
             "child-src is used as a legacy umbrella; frame-src/worker-src split is clearer in modern CSP.",
             "Prefer explicit frame-src and worker-src directives for clarity.")

    # deterministic ordering
    findings.sort(key=lambda f: (SEVERITY_ORDER[f.severity], f.rule_id, f.directive, f.evidence))
    return findings
