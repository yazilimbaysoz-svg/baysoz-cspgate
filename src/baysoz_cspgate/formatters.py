from __future__ import annotations

import json

from .engine import ScanResult


def to_json(result: ScanResult) -> str:
    return json.dumps(result.to_dict(), indent=2, ensure_ascii=False) + "\n"


def to_text(result: ScanResult) -> str:
    lines: list[str] = []
    lines.append("baysoz-cspgate — Content-Security-Policy conformance & red-team oracle")
    lines.append("Baysöz Labs <baysozlabs@proton.me>")
    lines.append("")
    summary = result.to_dict()["summary"]
    counts = summary["counts"]
    lines.append(
        f"Policies: {summary['policies']}  Findings: {summary['findings']}  "
        f"(high={counts['high']} medium={counts['medium']} low={counts['low']} info={counts['info']})  "
        f"fail_on={result.fail_on.value}  exit={summary['exit_code']}"
    )
    lines.append("")

    for report in result.reports:
        lines.append(f"== {report.source_name}")
        policy = report.policy.source() or "<empty>"
        if len(policy) > 220:
            policy = policy[:217] + "..."
        lines.append(f"Policy: {policy}")
        if not report.findings:
            lines.append("  OK  No findings.")
            lines.append("")
            continue
        for f in report.findings:
            lines.append(f"  [{f.severity.value.upper():6}] {f.rule_id} {f.title}")
            lines.append(f"           directive: {f.directive}")
            lines.append(f"           evidence : {f.evidence}")
            lines.append(f"           message  : {f.message}")
            lines.append(f"           fix      : {f.remediation}")
        lines.append("")

    if result.exit_code == 0:
        lines.append("PASS: no findings at or above fail-on threshold.")
    else:
        lines.append("FAIL: findings at or above fail-on threshold detected.")
    return "\n".join(lines) + ("\n" if not lines[-1].endswith("\n") else "")


def to_sarif_json(result: ScanResult) -> str:
    from .sarif import to_sarif

    return json.dumps(to_sarif(result), indent=2, ensure_ascii=False) + "\n"


def emit(result: ScanResult, fmt: str) -> str:
    fmt_norm = fmt.lower()
    if fmt_norm == "text":
        return to_text(result)
    if fmt_norm == "json":
        return to_json(result)
    if fmt_norm == "sarif":
        return to_sarif_json(result)
    raise ValueError(f"unsupported format: {fmt!r}")
