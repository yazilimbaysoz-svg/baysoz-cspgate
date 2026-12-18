from baysoz_cspgate.engine import scan_text
from baysoz_cspgate.model import Severity
from baysoz_cspgate.parser import parse_policy
from baysoz_cspgate.rules import analyze


def _ids(policy_str: str) -> set[str]:
    return {f.rule_id for f in analyze(parse_policy(policy_str))}


def _findings(policy_str: str):
    return analyze(parse_policy(policy_str))


def _by_id(policy_str: str, rule_id: str):
    return [f for f in _findings(policy_str) if f.rule_id == rule_id]


def test_empty_policy_flags_csp001():
    ids = _ids("")
    assert "CSP001" in ids


def test_safe_policy_minimal_findings():
    policy = (
        "default-src 'none'; script-src 'self'; object-src 'none'; "
        "base-uri 'none'; frame-ancestors 'none'; form-action 'self'; "
        "upgrade-insecure-requests; report-to csp-endpoint"
    )
    findings = _findings(policy)
    ids = {f.rule_id for f in findings}
    # should not have high-risk script/object/base/frame issues
    assert "CSP001" not in ids
    assert "CSP002" not in ids
    assert "CSP003" not in ids
    assert "CSP004" not in ids
    assert "CSP005" not in ids
    assert "CSP006" not in ids
    assert "CSP007" not in ids
    assert "CSP008" not in ids
    assert "CSP016" not in ids
    assert "CSP020" not in ids


def test_unsafe_inline_script():
    f = _by_id("default-src 'self'; script-src 'self' 'unsafe-inline'", "CSP002")
    assert f
    assert f[0].severity == Severity.HIGH


def test_unsafe_inline_with_nonce_downgraded():
    f = _by_id("default-src 'self'; script-src 'self' 'nonce-abc123' 'unsafe-inline'", "CSP002")
    assert f
    assert f[0].severity == Severity.LOW


def test_unsafe_eval_detected():
    f = _by_id("script-src 'self' 'unsafe-eval'; object-src 'none'", "CSP003")
    assert f
    assert f[0].severity == Severity.HIGH


def test_wildcard_script_detected():
    f = _by_id("script-src *; object-src 'none'", "CSP004")
    assert f


def test_missing_script_src_and_default():
    f = _by_id("object-src 'none'", "CSP005")
    assert f


def test_object_src_missing():
    f = _by_id("script-src 'self'", "CSP006")
    assert f


def test_object_src_broad():
    f = _by_id("default-src 'self'; object-src https:", "CSP006")
    assert f


def test_base_uri_missing():
    f = _by_id("default-src 'self'; script-src 'self'; object-src 'none'", "CSP007")
    assert f


def test_base_uri_wildcard():
    f = _by_id("default-src 'self'; base-uri *; object-src 'none'", "CSP007")
    assert f


def test_frame_ancestors_missing():
    f = _by_id("default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'", "CSP008")
    assert f


def test_frame_ancestors_wildcard():
    f = _by_id("default-src 'self'; frame-ancestors *; object-src 'none'; base-uri 'self'", "CSP008")
    assert f


def test_default_src_missing():
    f = _by_id("script-src 'self'; object-src 'none'", "CSP009")
    assert f


def test_unsafe_inline_style():
    f = _by_id("default-src 'self'; style-src 'self' 'unsafe-inline'", "CSP010")
    assert f
    assert f[0].severity == Severity.MEDIUM


def test_data_blob_script():
    f = _by_id("default-src 'none'; script-src 'self' data: blob:", "CSP011")
    assert f


def test_trusted_types_missing():
    f = _by_id("default-src 'self'", "CSP012")
    assert f


def test_upgrade_insecure_requests_missing():
    f = _by_id("default-src 'self'", "CSP013")
    assert f


def test_duplicate_directives():
    f = _by_id("default-src 'self'; script-src 'self'; script-src 'unsafe-inline'", "CSP014")
    assert f


def test_report_uri_only_legacy():
    f = _by_id("default-src 'self'; report-uri /csp", "CSP015")
    assert f
    assert "CSP019" not in _ids("default-src 'self'; report-uri /csp")


def test_http_script_source():
    f = _by_id("default-src 'none'; script-src http://cdn.example.com/app.js", "CSP016")
    assert f


def test_broad_host_wildcard():
    f = _by_id("default-src 'none'; script-src https://*.example.com", "CSP017")
    assert f


def test_form_action_missing():
    f = _by_id("default-src 'self'", "CSP018")
    assert f


def test_form_action_wildcard():
    f = _by_id("default-src 'self'; form-action *", "CSP018")
    assert f


def test_reporting_missing():
    f = _by_id("default-src 'self'", "CSP019")
    assert f


def test_default_src_wildcard():
    f = _by_id("default-src *; object-src 'none'", "CSP020")
    assert f


def test_bypass_prone_cdn():
    f = _by_id("default-src 'none'; script-src https://cdn.jsdelivr.net", "CSP022")
    assert f


def test_nonce_based_policy_no_unsafe_inline_high():
    # Nonce + strict-dynamic is a strong pattern
    policy = (
        "default-src 'none'; script-src 'nonce-abc123' 'strict-dynamic'; "
        "object-src 'none'; base-uri 'none'; frame-ancestors 'none'; "
        "form-action 'none'; upgrade-insecure-requests; report-to csp"
    )
    ids = _ids(policy)
    assert "CSP002" not in ids  # no unsafe-inline present
    assert "CSP003" not in ids
    assert "CSP004" not in ids
    assert "CSP005" not in ids


def test_unsafe_eval_wasm():
    f = _by_id("default-src 'none'; script-src 'self' 'wasm-unsafe-eval'", "CSP003")
    assert f


def test_scan_text_fail_on_high():
    r = scan_text("script-src 'self' 'unsafe-inline'; object-src 'none'", fail_on=Severity.HIGH)
    assert r.exit_code == 1


def test_scan_text_pass_when_only_low():
    # create a policy that only triggers low/info: missing upgrade-insecure-requests, reporting, trusted-types etc
    policy = (
        "default-src 'none'; script-src 'self'; object-src 'none'; base-uri 'none'; "
        "frame-ancestors 'none'; form-action 'self'; upgrade-insecure-requests; report-to x"
    )
    r = scan_text(policy, fail_on=Severity.HIGH)
    # this policy may still trigger CSP012 (medium) or others; check counts carefully
    highs = [f for f in r.findings if f.severity == Severity.HIGH]
    assert not highs


def test_scan_text_fail_on_info_catches_anything():
    r = scan_text("default-src 'self'", fail_on=Severity.INFO)
    assert r.exit_code == 1
