import pytest

from codeguard import analyze_source
from codeguard.analyzer import evaluate_task
from codeguard.models import Severity


def test_flags_eval_and_exec() -> None:
    report = analyze_source("x = eval(user_input)\nexec(x)")
    assert {item.rule_id for item in report.findings} == {"CG001", "CG002"}
    assert all(item.severity == Severity.HIGH for item in report.findings)


def test_flags_shell_true_and_pickle() -> None:
    source = "import pickle\npickle.loads(data)\nimport subprocess\nsubprocess.run(cmd, shell=True)"
    report = analyze_source(source)
    assert {"CG101", "CG202", "CG201"} <= {item.rule_id for item in report.findings}


def test_complexity_counts_functions_and_decisions() -> None:
    report = analyze_source("def f(x):\n    if x:\n        return 1\n    return 0")
    assert report.complexity.functions == 1
    assert report.complexity.approximate_cyclomatic == 2
    assert report.complexity.max_nesting == 1


def test_syntax_error_is_reported() -> None:
    with pytest.raises(ValueError, match="invalid Python syntax"):
        analyze_source("def broken(:\n pass")


def test_task_evaluator_checks_markers() -> None:
    result = evaluate_task(
        "def normalize(x):\n return x.casefold()",
        {"required_strings": ["casefold"], "forbidden_strings": ["eval("], "minimum_functions": 1},
    )
    assert result["passed"] is True


def test_task_evaluator_rejects_bad_spec() -> None:
    with pytest.raises(ValueError):
        evaluate_task("x=1", {"required_strings": "not-a-list"})
