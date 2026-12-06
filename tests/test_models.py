from codeguard import analyze_source


def test_empty_source_has_zero_lines_and_no_findings() -> None:
    report = analyze_source("")
    assert report.lines_of_code == 0
    assert report.findings == ()
    assert report.risk_score == 0


def test_risk_score_is_capped() -> None:
    source = "\n".join("eval(x)" for _ in range(15))
    assert analyze_source(source).risk_score == 100
