import json

from baysoz_cspgate.cli import main
from baysoz_cspgate.engine import scan_text
from baysoz_cspgate.formatters import to_json, to_sarif_json, to_text


SAFE_POLICY = (
    "default-src 'none'; script-src 'self'; object-src 'none'; "
    "base-uri 'none'; frame-ancestors 'none'; form-action 'self'; "
    "upgrade-insecure-requests; report-to csp-endpoint"
)
BAD_POLICY = "default-src *; script-src * 'unsafe-inline' 'unsafe-eval' http://cdn.evil.com; object-src *"


def test_cli_rules_text(capsys):
    code = main(["rules"])
    out = capsys.readouterr().out
    assert code == 0
    assert "CSP001" in out
    assert "Baysöz Labs" in out


def test_cli_rules_json(capsys):
    code = main(["rules", "--format", "json"])
    out = capsys.readouterr().out
    assert code == 0
    data = json.loads(out)
    assert any(r["rule_id"] == "CSP002" for r in data)


def test_cli_scan_policy_text(capsys):
    code = main(["scan", "--policy", BAD_POLICY, "--format", "text"])
    out = capsys.readouterr().out
    assert code == 1
    assert "FAIL" in out
    assert "CSP002" in out


def test_cli_scan_safe_pass(capsys):
    code = main(["scan", "--policy", SAFE_POLICY, "--format", "text", "--fail-on", "high"])
    out = capsys.readouterr().out
    assert code == 0
    assert "PASS" in out


def test_cli_scan_json_output(capsys):
    code = main(["scan", "--policy", BAD_POLICY, "--format", "json"])
    out = capsys.readouterr().out
    data = json.loads(out)
    assert data["tool"]["vendor"] == "Baysöz Labs"
    assert data["tool"]["contact"] == "baysozlabs@proton.me"
    assert data["summary"]["findings"] > 0
    assert code == 1


def test_cli_scan_sarif_output(capsys):
    code = main(["scan", "--policy", BAD_POLICY, "--format", "sarif"])
    out = capsys.readouterr().out
    data = json.loads(out)
    assert data["version"] == "2.1.0"
    run = data["runs"][0]
    assert run["tool"]["driver"]["name"] == "baysoz-cspgate"
    assert run["tool"]["driver"]["organization"] == "Baysöz Labs"
    assert len(run["results"]) > 0
    assert code == 1


def test_cli_scan_file(tmp_path, capsys):
    p = tmp_path / "policy.txt"
    p.write_text(BAD_POLICY, encoding="utf-8")
    code = main(["scan", "--file", str(p), "--format", "text"])
    out = capsys.readouterr().out
    assert code == 1
    assert str(p) in out


def test_cli_scan_stdin(monkeypatch, capsys):
    import io
    monkeypatch.setattr("sys.stdin", io.StringIO(BAD_POLICY))
    code = main(["scan", "--stdin", "--format", "json"])
    out = capsys.readouterr().out
    data = json.loads(out)
    assert data["summary"]["policies"] == 1
    assert code == 1


def test_cli_missing_file(capsys):
    code = main(["scan", "--file", "/nope/missing.txt"])
    err = capsys.readouterr().err
    assert code == 2
    assert "not found" in err


def test_cli_bad_fail_on(capsys):
    code = main(["scan", "--policy", "default-src 'self'", "--fail-on", "nope"])
    err = capsys.readouterr().err
    assert code == 2
    assert "invalid severity" in err


def test_cli_version(capsys):
    try:
        main(["--version"])
    except SystemExit as e:
        assert e.code == 0
    out = capsys.readouterr().out
    assert "Baysöz Labs" in out
    assert "baysozlabs@proton.me" in out


def test_text_formatter_contains_vendor():
    r = scan_text(BAD_POLICY)
    text = to_text(r)
    assert "Baysöz Labs" in text
    assert "baysozlabs@proton.me" in text


def test_sarif_contains_rule_metadata():
    r = scan_text(BAD_POLICY)
    sarif = json.loads(to_sarif_json(r))
    rules = sarif["runs"][0]["tool"]["driver"]["rules"]
    ids = {rule["id"] for rule in rules}
    assert "CSP002" in ids
    assert "CSP001" in ids


def test_json_roundtrip_shape():
    r = scan_text(BAD_POLICY)
    data = json.loads(to_json(r))
    assert data["tool"]["name"] == "baysoz-cspgate"
    assert "reports" in data
    assert isinstance(data["reports"], list)


def test_cli_output_file(tmp_path, capsys):
    out_path = tmp_path / "out.sarif"
    code = main(["scan", "--policy", BAD_POLICY, "--format", "sarif", "-o", str(out_path)])
    assert code == 1
    data = json.loads(out_path.read_text(encoding="utf-8"))
    assert data["version"] == "2.1.0"
