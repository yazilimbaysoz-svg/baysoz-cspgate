from baysoz_cspgate.engine import get_rule, list_rules, parse_fail_on, scan_file, scan_text
from baysoz_cspgate.model import Severity


def test_list_rules_has_22():
    rules = list_rules()
    assert len(rules) >= 20
    ids = {r["rule_id"] for r in rules}
    assert "CSP001" in ids
    assert "CSP022" in ids


def test_get_rule():
    r = get_rule("csp003")
    assert r is not None
    assert r.severity == Severity.HIGH


def test_parse_fail_on():
    assert parse_fail_on("HIGH") == Severity.HIGH
    assert parse_fail_on("medium") == Severity.MEDIUM


def test_scan_file(tmp_path):
    p = tmp_path / "p.txt"
    p.write_text("default-src *", encoding="utf-8")
    result = scan_file(p)
    assert result.to_dict()["summary"]["policies"] == 1
    assert result.counts["high"] + result.counts["medium"] > 0


def test_scan_text_multiple_policies():
    text = "default-src 'self'\nscript-src 'unsafe-inline'\n"
    result = scan_text(text)
    assert len(result.reports) == 2


def test_exit_code_zero_when_no_findings_at_threshold():
    # A very strict policy should not produce high findings
    policy = (
        "default-src 'none'; script-src 'self'; object-src 'none'; "
        "base-uri 'none'; frame-ancestors 'none'; form-action 'self'; "
        "upgrade-insecure-requests; report-to csp"
    )
    r = scan_text(policy, fail_on=Severity.HIGH)
    assert r.exit_code == 0


def test_scan_result_to_dict_shape():
    r = scan_text("default-src *")
    d = r.to_dict()
    assert d["tool"]["vendor"] == "Baysöz Labs"
    assert "summary" in d
    assert "reports" in d
