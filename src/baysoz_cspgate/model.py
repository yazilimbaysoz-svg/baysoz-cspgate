from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Severity(str, Enum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        return {"info": 0, "low": 1, "medium": 2, "high": 3}[self.value]

    @property
    def sarif_level(self) -> str:
        if self is Severity.HIGH:
            return "error"
        if self is Severity.MEDIUM:
            return "warning"
        return "note"


SEVERITY_ORDER = {Severity.HIGH: 0, Severity.MEDIUM: 1, Severity.LOW: 2, Severity.INFO: 3}


@dataclass(slots=True)
class Finding:
    rule_id: str
    severity: Severity
    title: str
    message: str
    directive: str
    evidence: str
    remediation: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity.value,
            "title": self.title,
            "message": self.message,
            "directive": self.directive,
            "evidence": self.evidence,
            "remediation": self.remediation,
        }


@dataclass(slots=True)
class Policy:
    raw: str
    directives: dict[str, list[str]] = field(default_factory=dict)

    def get(self, name: str) -> list[str] | None:
        return self.directives.get(name.lower())

    def has(self, name: str) -> bool:
        return name.lower() in self.directives

    def effective(self, name: str) -> list[str] | None:
        """Return directive values, falling back to default-src for fetch directives."""
        key = name.lower()
        if key in self.directives:
            return self.directives[key]
        fetch_fallback = {
            "script-src", "script-src-elem", "script-src-attr",
            "style-src", "style-src-elem", "style-src-attr",
            "img-src", "connect-src", "font-src", "object-src",
            "media-src", "frame-src", "worker-src", "manifest-src",
            "prefetch-src", "fenced-frame-src", "child-src",
        }
        if key in fetch_fallback and "default-src" in self.directives:
            return self.directives["default-src"]
        return None

    def source(self) -> str:
        return self.raw.strip()
