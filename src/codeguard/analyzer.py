"""AST-only source analyzer. Candidate code is parsed, never executed."""

from __future__ import annotations

import ast
from collections.abc import Iterable

from codeguard.models import AnalysisReport, Complexity, Finding
from codeguard.rules import (
    DANGEROUS_CALLS,
    DANGEROUS_IMPORTS,
    PICKLE_LOADS_RULE,
    SHELL_RULE,
)


class _Analyzer(ast.NodeVisitor):
    def __init__(self, source_lines: list[str]) -> None:
        self.source_lines = source_lines
        self.findings: list[Finding] = []
        self.functions = 0
        self.classes = 0
        self.nesting = 0
        self.max_nesting = 0
        self.decisions = 0

    def _add(self, rule_id: str, severity: object, message: str, node: ast.AST) -> None:
        line = getattr(node, "lineno", 1)
        column = getattr(node, "col_offset", 0)
        excerpt = self.source_lines[line - 1].strip() if 0 < line <= len(self.source_lines) else ""
        from codeguard.models import Severity
        assert isinstance(severity, Severity)
        self.findings.append(
            Finding(rule_id, severity, line, column, message, excerpt[:240])
        )

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            root = alias.name.split(".", 1)[0]
            rule = DANGEROUS_IMPORTS.get(root)
            if rule:
                self._add(rule.rule_id, rule.severity, rule.message, node)
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        root = (node.module or "").split(".", 1)[0]
        rule = DANGEROUS_IMPORTS.get(root)
        if rule:
            self._add(rule.rule_id, rule.severity, rule.message, node)
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        function_name = node.func.id if isinstance(node.func, ast.Name) else None
        if function_name in DANGEROUS_CALLS:
            rule = DANGEROUS_CALLS[function_name]
            self._add(rule.rule_id, rule.severity, rule.message, node)
        if isinstance(node.func, ast.Attribute):
            if node.func.attr == "loads" and isinstance(node.func.value, ast.Name):
                if node.func.value.id == "pickle":
                    self._add(
                        PICKLE_LOADS_RULE.rule_id, PICKLE_LOADS_RULE.severity,
                        PICKLE_LOADS_RULE.message, node
                    )
            if node.func.attr in {"run", "Popen", "call", "check_call", "check_output"}:
                if any(keyword.arg == "shell" and isinstance(keyword.value, ast.Constant)
                       and keyword.value.value is True for keyword in node.keywords):
                    self._add(SHELL_RULE.rule_id, SHELL_RULE.severity, SHELL_RULE.message, node)
        self.generic_visit(node)

    def _enter_scope(self) -> None:
        self.nesting += 1
        self.max_nesting = max(self.max_nesting, self.nesting)

    def _leave_scope(self) -> None:
        self.nesting -= 1

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self.functions += 1
        self._enter_scope()
        self.generic_visit(node)
        self._leave_scope()

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self.functions += 1
        self._enter_scope()
        self.generic_visit(node)
        self._leave_scope()

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        self.classes += 1
        self._enter_scope()
        self.generic_visit(node)
        self._leave_scope()

    def visit_If(self, node: ast.If) -> None:
        self.decisions += 1
        self.generic_visit(node)

    def visit_For(self, node: ast.For) -> None:
        self.decisions += 1
        self.generic_visit(node)

    def visit_AsyncFor(self, node: ast.AsyncFor) -> None:
        self.decisions += 1
        self.generic_visit(node)

    def visit_While(self, node: ast.While) -> None:
        self.decisions += 1
        self.generic_visit(node)

    def visit_ExceptHandler(self, node: ast.ExceptHandler) -> None:
        self.decisions += 1
        self.generic_visit(node)

    def visit_IfExp(self, node: ast.IfExp) -> None:
        self.decisions += 1
        self.generic_visit(node)

    def visit_BoolOp(self, node: ast.BoolOp) -> None:
        self.decisions += max(1, len(node.values) - 1)
        self.generic_visit(node)


def analyze_source(source: str) -> AnalysisReport:
    """Analyze Python source without importing or executing it."""
    if not isinstance(source, str):
        raise TypeError("source must be a string")
    lines = source.splitlines()
    try:
        tree = ast.parse(source)
    except SyntaxError as exc:
        raise ValueError(f"invalid Python syntax at line {exc.lineno}: {exc.msg}") from exc
    visitor = _Analyzer(lines)
    visitor.visit(tree)
    visitor.findings.sort(key=lambda item: (item.line, item.column, item.rule_id))
    complexity = Complexity(
        functions=visitor.functions,
        classes=visitor.classes,
        max_nesting=visitor.max_nesting,
        approximate_cyclomatic=1 + visitor.decisions,
    )
    return AnalysisReport(tuple(visitor.findings), complexity, len(lines))


def evaluate_task(source: str, spec: dict[str, object]) -> dict[str, object]:
    """Apply transparent source-level rubric checks to a candidate submission."""
    report = analyze_source(source)
    required = spec.get("required_strings", [])
    forbidden = spec.get("forbidden_strings", [])
    minimum_functions = spec.get("minimum_functions", 0)
    if not isinstance(required, list) or not all(isinstance(x, str) for x in required):
        raise ValueError("required_strings must be a list of strings")
    if not isinstance(forbidden, list) or not all(isinstance(x, str) for x in forbidden):
        raise ValueError("forbidden_strings must be a list of strings")
    if type(minimum_functions) is not int or minimum_functions < 0:
        raise ValueError("minimum_functions must be a non-negative integer")
    checks: list[dict[str, object]] = []
    for marker in required:
        checks.append({"check": f"required:{marker}", "passed": marker in source})
    for marker in forbidden:
        checks.append({"check": f"forbidden:{marker}", "passed": marker not in source})
    checks.append({
        "check": f"minimum_functions:{minimum_functions}",
        "passed": report.complexity.functions >= minimum_functions,
    })
    passed = all(bool(check["passed"]) for check in checks)
    return {
        "passed": passed,
        "checks_passed": sum(bool(item["passed"]) for item in checks),
        "checks_total": len(checks),
        "checks": checks,
        "static_analysis": report.to_dict(),
        "caveat": "Source-level rubric checks do not establish semantic correctness.",
    }
