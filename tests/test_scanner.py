from pathlib import Path

from secureflow.scanner import scan_path


def test_detects_hardcoded_secret(tmp_path: Path) -> None:
    source = tmp_path / "app.py"
    source.write_text('API_KEY = "example-secret-value-123"\n', encoding="utf-8")
    findings = scan_path(tmp_path)
    assert any(item.rule_id == "SF001" and item.line == 1 for item in findings)


def test_ignores_comment_lines(tmp_path: Path) -> None:
    source = tmp_path / "app.py"
    source.write_text('# password = "not-a-real-secret-value"\n', encoding="utf-8")
    assert scan_path(tmp_path) == []


def test_scans_javascript_patterns(tmp_path: Path) -> None:
    source = tmp_path / "app.js"
    source.write_text("element.innerHTML = userInput\n", encoding="utf-8")
    findings = scan_path(tmp_path)
    assert any(item.rule_id == "SF006" for item in findings)


def test_missing_path_raises(tmp_path: Path) -> None:
    missing = tmp_path / "missing"
    try:
        scan_path(missing)
    except FileNotFoundError:
        pass
    else:
        raise AssertionError("Expected FileNotFoundError")
