from __future__ import annotations

import re
from urllib.parse import urlsplit

# Host-source matching helpers for CSP source expressions.

SCHEME_SRC_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.\-]*:$")
NONCE_RE = re.compile(r"^'nonce-[A-Za-z0-9+/_\-]+=*'$")
HASH_RE = re.compile(r"^'(sha256|sha384|sha512)-[A-Za-z0-9+/_\-]+=*'$", re.IGNORECASE)


def is_scheme_source(expr: str) -> bool:
    return bool(SCHEME_SRC_RE.match(expr))


def is_nonce(expr: str) -> bool:
    return bool(NONCE_RE.match(expr))


def is_hash(expr: str) -> bool:
    return bool(HASH_RE.match(expr))


def is_keyword(expr: str) -> bool:
    return expr.startswith("'") and expr.endswith("'")


def normalize_host_expr(expr: str) -> str:
    """Normalize a host-like source expression for comparison."""
    e = expr.strip()
    # strip scheme
    if "://" in e:
        try:
            parts = urlsplit(e)
            host = parts.hostname or ""
            port = f":{parts.port}" if parts.port else ""
            path = parts.path or ""
            scheme = parts.scheme.lower()
            return f"{scheme}://{host.lower()}{port}{path}"
        except ValueError:
            return e.lower()
    return e.lower()


def host_of(expr: str) -> str | None:
    """Extract hostname from a source expression, if any."""
    e = expr.strip()
    if "://" in e:
        try:
            return (urlsplit(e).hostname or "").lower() or None
        except ValueError:
            return None
    # wildcard or bare host like *.example.com or example.com:443
    # strip port/path
    token = e.split("/")[0]
    if ":" in token and not token.startswith("["):
        token = token.rsplit(":", 1)[0]
    token = token.lower()
    if token in {"'none'", "'self'", "*", "'strict-dynamic'", "'unsafe-inline'", "'unsafe-eval'",
                 "'wasm-unsafe-eval'", "'unsafe-hashes'", "'report-sample'", "'inline-speculation-rules'"}:
        return None
    if is_scheme_source(token) or is_nonce(token) or is_hash(token):
        return None
    if token.startswith("'"):
        return None
    return token or None


def is_wildcard_host(expr: str) -> bool:
    h = host_of(expr)
    if h is None:
        # raw wildcard '*'
        return expr.strip() == "*"
    return h.startswith("*." ) or h == "*"


def is_broad_scheme(expr: str) -> bool:
    e = expr.strip().lower()
    return e in {"http:", "https:", "ws:", "wss:", "data:", "blob:", "filesystem:", "*"}


def matches_any_network(expr: str) -> bool:
    e = expr.strip().lower()
    return e in {"*", "http:", "https:", "http://*", "https://*", "http://*.*", "https://*.*"}
