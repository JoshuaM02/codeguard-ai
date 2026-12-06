"""Rule definitions for the intentionally small, auditable rule set."""

from __future__ import annotations

from dataclasses import dataclass
from codeguard.models import Severity


@dataclass(frozen=True, slots=True)
class Rule:
    rule_id: str
    severity: Severity
    message: str


DANGEROUS_CALLS: dict[str, Rule] = {
    "eval": Rule("CG001", Severity.HIGH, "Dynamic evaluation via eval()"),
    "exec": Rule("CG002", Severity.HIGH, "Dynamic execution via exec()"),
    "__import__": Rule("CG003", Severity.MEDIUM, "Dynamic module import"),
}

DANGEROUS_IMPORTS: dict[str, Rule] = {
    "pickle": Rule("CG101", Severity.MEDIUM, "pickle can execute code during deserialization"),
    "marshal": Rule("CG102", Severity.MEDIUM, "marshal handles implementation-specific code objects"),
}

SHELL_RULE = Rule(
    "CG201", Severity.HIGH, "Subprocess call enables shell=True"
)
PICKLE_LOADS_RULE = Rule(
    "CG202", Severity.HIGH, "Deserializing untrusted data with pickle.loads() is unsafe"
)
