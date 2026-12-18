from __future__ import annotations

from .model import Policy


def _clean_token(token: str) -> str:
    return token.strip()


def parse_policy(raw: str) -> Policy:
    """Parse a CSP header value into a Policy.

    Handles multiple directives separated by ';'. Directive names are normalized
    to lowercase. Source expressions preserve original case for matching but are
    stored as-is. Duplicate directive names are flagged by keeping the first
    occurrence (per CSP3, duplicates are ignored) but we record all for analysis.
    """
    directives: dict[str, list[str]] = {}
    if raw is None:
        return Policy(raw="", directives=directives)
    text = raw.strip()
    if not text:
        return Policy(raw=text, directives=directives)
    # Split on semicolons; ignore empty segments
    for segment in text.split(";"):
        seg = segment.strip()
        if not seg:
            continue
        parts = seg.split()
        if not parts:
            continue
        name = parts[0].lower()
        values = [_clean_token(p) for p in parts[1:] if _clean_token(p)]
        # Per CSP: if a directive appears multiple times, the first is used.
        # We keep the first but the analyzer will flag duplicates via raw scan.
        if name not in directives:
            directives[name] = values
    return Policy(raw=text, directives=directives)


def parse_policies(raw: str) -> list[Policy]:
    """Parse potentially multiple CSP header values separated by newlines."""
    policies: list[Policy] = []
    for line in raw.replace("\r\n", "\n").split("\n"):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        policies.append(parse_policy(line))
    return policies


def directive_names_in_order(raw: str) -> list[str]:
    names: list[str] = []
    for segment in raw.split(";"):
        seg = segment.strip()
        if not seg:
            continue
        parts = seg.split()
        if parts:
            names.append(parts[0].lower())
    return names
