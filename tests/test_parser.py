from baysoz_cspgate.parser import directive_names_in_order, parse_policies, parse_policy


def test_parse_simple_policy():
    p = parse_policy("default-src 'self'; script-src 'self' https://cdn.example.com")
    assert p.get("default-src") == ["'self'"]
    assert p.get("script-src") == ["'self'", "https://cdn.example.com"]


def test_parse_case_insensitive_directive_name():
    p = parse_policy("DEFAULT-SRC 'none'; SCRIPT-SRC 'self'")
    assert p.has("default-src")
    assert p.has("script-src")


def test_parse_empty():
    p = parse_policy("")
    assert p.directives == {}


def test_parse_duplicate_keeps_first():
    p = parse_policy("script-src 'self'; script-src *")
    assert p.get("script-src") == ["'self'"]


def test_parse_policies_multiple_lines():
    policies = parse_policies("default-src 'self'\n# comment\nscript-src 'none'\n")
    assert len(policies) == 2
    assert policies[0].has("default-src")
    assert policies[1].has("script-src")


def test_directive_names_in_order():
    names = directive_names_in_order("default-src 'self'; script-src 'self'; default-src 'none'")
    assert names == ["default-src", "script-src", "default-src"]


def test_parse_trailing_semicolon():
    p = parse_policy("default-src 'self';")
    assert p.get("default-src") == ["'self'"]
