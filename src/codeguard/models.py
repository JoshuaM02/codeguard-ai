"""Typed report models."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from enum import Enum
from typing import Any


class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


@dataclass(frozen=True, slots=True)
class Finding:
    rule_id: str
    severity: Severity
    line: int
    column: int
    message: str
    excerpt: str

    def to_dict(self) -> dict[str, Any]:
        result = asdict(self)
        result["severity"] = self.severity.value
        return result


@dataclass(frozen=True, slots=True)
class Complexity:
    functions: int
    classes: int
    max_nesting: int
    approximate_cyclomatic: int


@dataclass(frozen=True, slots=True)
class AnalysisReport:
    findings: tuple[Finding, ...]
    complexity: Complexity
    lines_of_code: int

    @property
    def risk_score(self) -> int:
        weights = {
            Severity.INFO: 1,
            Severity.LOW: 2,
            Severity.MEDIUM: 5,
            Severity.HIGH: 10,
        }
        return min(100, sum(weights[item.severity] for item in self.findings))

    def to_dict(self) -> dict[str, Any]:
        return {
            "risk_score": self.risk_score,
            "lines_of_code": self.lines_of_code,
            "complexity": asdict(self.complexity),
            "findings": [finding.to_dict() for finding in self.findings],
            "interpretation": (
                "Heuristic score only; not a probability, security certification, "
                "or proof of correctness."
            ),
        }
