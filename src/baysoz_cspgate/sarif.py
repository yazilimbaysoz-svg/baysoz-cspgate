from __future__ import annotations

from typing import Any

from . import __version__
from .engine import ScanResult
from .rules import RULE_DEFS


def to_sarif(result: ScanResult) -> dict[str, Any]:
    rules = []
    for r in RULE_DEFS:
        rules.append({
            "id": r.rule_id,
            "name": r.rule_id,
            "shortDescription": {"text": r.title},
            "fullDescription": {"text": r.description},
            "defaultConfiguration": {"level": r.severity.sarif_level},
            "helpUri": "https://github.com/yazilimbaysoz-svg/baysoz-cspgate#rules",
            "properties": {
                "severity": r.severity.value,
                "security-severity": _security_severity(r.severity.value),
            },
        })

    results = []
    for report in result.reports:
        for f in report.findings:
            results.append({
                "ruleId": f.rule_id,
                "level": f.severity.sarif_level,
                "message": {"text": f"{f.message} Evidence: {f.evidence}"},
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": {"uri": report.source_name},
                        "region": {"startLine": 1, "startColumn": 1},
                    }
                }],
                "properties": {
                    "directive": f.directive,
                    "remediation": f.remediation,
                    "severity": f.severity.value,
                    "policy": report.policy.source(),
                },
            })

    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "baysoz-cspgate",
                        "version": __version__,
                        "informationUri": "https://github.com/yazilimbaysoz-svg/baysoz-cspgate",
                        "organization": "Baysöz Labs",
                        "contact": {"email": "baysozlabs@proton.me"},
                        "rules": rules,
                    }
                },
                "results": results,
                "invocations": [
                    {
                        "executionSuccessful": True,
                        "properties": {
                            "fail_on": result.fail_on.value,
                            "policies": len(result.reports),
                        },
                    }
                ],
            }
        ],
    }


def _security_severity(severity: str) -> str:
    return {
        "high": "8.5",
        "medium": "6.0",
        "low": "3.5",
        "info": "0.0",
    }[severity]
