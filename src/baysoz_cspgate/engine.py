from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

from . import __version__
from .model import Finding, Policy, Severity
from .parser import parse_policies
from .rules import RULE_DEFS, RULE_INDEX, analyze
from .rules import RuleDef


@dataclass(slots=True)
class PolicyReport:
    source_name: str
    policy: Policy
    findings: list[Finding]

    @property
    def counts(self) -> dict[str, int]:
        out = {"high": 0, "medium": 0, "low": 0, "info": 0}
        for f in self.findings:
            out[f.severity.value] += 1
        return out

    @property
    def max_severity(self) -> Severity | None:
        if not self.findings:
            return None
        return max(self.findings, key=lambda f: f.severity.rank).severity

    def to_dict(self) -> dict[str, Any]:
        return {
            "source": self.source_name,
            "policy": self.policy.source(),
            "counts": self.counts,
            "findings": [f.to_dict() for f in self.findings],
        }


@dataclass(slots=True)
class ScanResult:
    reports: list[PolicyReport]
    fail_on: Severity = Severity.HIGH

    @property
    def findings(self) -> list[Finding]:
        out: list[Finding] = []
        for r in self.reports:
            out.extend(r.findings)
        return out

    @property
    def counts(self) -> dict[str, int]:
        out = {"high": 0, "medium": 0, "low": 0, "info": 0}
        for f in self.findings:
            out[f.severity.value] += 1
        return out

    @property
    def exit_code(self) -> int:
        threshold = self.fail_on.rank
        for f in self.findings:
            if f.severity.rank >= threshold:
                return 1
        return 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool": {
                "name": "baysoz-cspgate",
                "version": __version__,
                "vendor": "Baysöz Labs",
                "contact": "baysozlabs@proton.me",
            },
            "fail_on": self.fail_on.value,
            "summary": {
                "policies": len(self.reports),
                "findings": len(self.findings),
                "counts": self.counts,
                "exit_code": self.exit_code,
            },
            "reports": [r.to_dict() for r in self.reports],
        }


def scan_text(
    text: str, source_name: str = "<inline>", fail_on: Severity = Severity.HIGH
) -> ScanResult:
    policies = parse_policies(text)
    if not policies:
        # treat as a single empty policy
        policies = [Policy(raw="")]
    reports = [
        PolicyReport(source_name=source_name, policy=p, findings=analyze(p))
        for p in policies
    ]
    return ScanResult(reports=reports, fail_on=fail_on)


def scan_file(path: str | Path, fail_on: Severity = Severity.HIGH) -> ScanResult:
    p = Path(path)
    text = p.read_text(encoding="utf-8")
    return scan_text(text, source_name=str(p), fail_on=fail_on)


def _severity_from_str(value: str) -> Severity:
    v = value.strip().lower()
    for sev in Severity:
        if sev.value == v:
            return sev
    raise ValueError(f"invalid severity: {value!r} (expected: high, medium, low, info)")


def parse_fail_on(value: str) -> Severity:
    return _severity_from_str(value)


def list_rules() -> list[dict[str, str]]:
    return [
        {
            "rule_id": r.rule_id,
            "severity": r.severity.value,
            "title": r.title,
            "description": r.description,
        }
        for r in RULE_DEFS
    ]


def get_rule(rule_id: str) -> RuleDef | None:
    return RULE_INDEX.get(rule_id.upper())
