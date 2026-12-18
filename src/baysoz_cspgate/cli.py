from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __author__, __email__, __version__
from .engine import get_rule, list_rules, parse_fail_on, scan_file, scan_text
from .formatters import emit

BANNER = f"baysoz-cspgate {__version__} — by {__author__} <{__email__}>"


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="baysoz-cspgate",
        description=(
            "Offline Content-Security-Policy conformance and red-team bypass oracle "
            f"with deterministic SARIF CI gates. By {__author__} <{__email__}>."
        ),
        epilog=(
            "Examples:\n"
            "  baysoz-cspgate scan --policy \"default-src 'self'; script-src 'self'\"\n"
            "  baysoz-cspgate scan --file policy.txt --format sarif --fail-on medium\n"
            "  baysoz-cspgate rules\n\n"
            f"{__author__} <{__email__}> | https://github.com/yazilimbaysoz-svg/baysoz-cspgate"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("--version", action="version", version=BANNER)

    sub = p.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="Scan a CSP policy for conformance and bypass risks")
    src = scan.add_mutually_exclusive_group(required=True)
    src.add_argument("--policy", help="CSP policy string to scan")
    src.add_argument("--file", help="Path to file containing CSP policy line(s)")
    src.add_argument("--stdin", action="store_true", help="Read policy from stdin")
    scan.add_argument("--format", choices=["text", "json", "sarif"], default="text",
                      help="Output format (default: text)")
    scan.add_argument(
        "--fail-on",
        default="high",
        help=(
            "Exit non-zero when findings at/above severity exist: "
            "high|medium|low|info (default: high)"
        ),
    )
    scan.add_argument("--output", "-o", help="Write output to file instead of stdout")

    rules_p = sub.add_parser("rules", help="List detection rules")
    rules_p.add_argument("--format", choices=["text", "json"], default="text")
    rules_p.add_argument("--id", dest="rule_id", help="Show a single rule by ID (e.g. CSP002)")

    return p


def _cmd_rules(args: argparse.Namespace) -> int:
    if args.rule_id:
        rule = get_rule(args.rule_id)
        if rule is None:
            print(f"Unknown rule: {args.rule_id}", file=sys.stderr)
            return 2
        if args.format == "json":
            import json
            print(json.dumps({
                "rule_id": rule.rule_id,
                "severity": rule.severity.value,
                "title": rule.title,
                "description": rule.description,
            }, indent=2, ensure_ascii=False))
        else:
            print(f"{rule.rule_id} [{rule.severity.value}] {rule.title}")
            print(f"  {rule.description}")
        return 0

    rules = list_rules()
    if args.format == "json":
        import json
        print(json.dumps(rules, indent=2, ensure_ascii=False))
    else:
        print(f"baysoz-cspgate rules ({len(rules)}) — {__author__} <{__email__}>")
        for r in rules:
            print(f"{r['rule_id']:7} {r['severity'].upper():6} {r['title']}")
    return 0


def _cmd_scan(args: argparse.Namespace) -> int:
    try:
        fail_on = parse_fail_on(args.fail_on)
    except ValueError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2

    try:
        if args.policy is not None:
            result = scan_text(args.policy, source_name="<policy>", fail_on=fail_on)
        elif args.stdin:
            data = sys.stdin.read()
            result = scan_text(data, source_name="<stdin>", fail_on=fail_on)
        else:
            path = Path(args.file)
            if not path.exists():
                print(f"error: file not found: {path}", file=sys.stderr)
                return 2
            result = scan_file(path, fail_on=fail_on)
    except (OSError, UnicodeDecodeError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2

    try:
        output = emit(result, args.format)
    except ValueError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2

    if args.output:
        try:
            Path(args.output).write_text(output, encoding="utf-8")
        except OSError as e:
            print(f"error: cannot write output: {e}", file=sys.stderr)
            return 2
    else:
        sys.stdout.write(output)

    return result.exit_code


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    if args.command == "rules":
        return _cmd_rules(args)
    if args.command == "scan":
        return _cmd_scan(args)
    parser.print_help()
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
