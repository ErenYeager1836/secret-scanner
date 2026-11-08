"""
Tests for CLI invocations, argument handling, exit codes, and output formatting.
"""

import json
from pathlib import Path
from secret_scanner.cli import main
from tests.conftest import FAKE_AWS_KEY, FAKE_GH_CLASSIC


def test_cli_clean_directory_exit_code_zero(tmp_path: Path, capsys):
    (tmp_path / "hello.py").write_text("print('All clean')\n", encoding="utf-8")
    code = main([str(tmp_path)])
    assert code == 0
    captured = capsys.readouterr()
    assert "[PASSED]" in captured.out


def test_cli_findings_exit_code_one(tmp_path: Path, capsys):
    (tmp_path / "leaked.env").write_text(f"AWS_KEY={FAKE_AWS_KEY}\n", encoding="utf-8")
    code = main([str(tmp_path)])
    assert code == 1
    captured = capsys.readouterr()
    assert "[ALERT]" in captured.out
    assert "AK" in captured.out


def test_cli_json_output(tmp_path: Path, capsys):
    (tmp_path / "leaked.env").write_text(f"TOKEN={FAKE_GH_CLASSIC}\n", encoding="utf-8")
    code = main([str(tmp_path), "--format", "json"])
    assert code == 1
    captured = capsys.readouterr()
    data = json.loads(captured.out)
    assert data["scanner"] == "secret-scanner"
    assert data["total_findings"] >= 1
    assert data["findings"][0]["rule_id"] == "github-pat-classic"
    # Ensure raw secret is never present in JSON output
    assert "fake12345678901234567890123456789012" not in captured.out


def test_cli_output_to_file(tmp_path: Path):
    (tmp_path / "leaked.env").write_text(f"AWS_KEY={FAKE_AWS_KEY}\n", encoding="utf-8")
    report_file = tmp_path / "report.json"

    code = main([str(tmp_path), "--format", "json", "--output", str(report_file)])
    assert code == 1
    assert report_file.exists()

    data = json.loads(report_file.read_text(encoding="utf-8"))
    assert data["total_findings"] >= 1


def test_cli_sarif_output(tmp_path: Path, capsys):
    (tmp_path / "leaked.env").write_text(f"TOKEN={FAKE_GH_CLASSIC}\n", encoding="utf-8")
    code = main([str(tmp_path), "--format", "sarif"])
    assert code == 1
    captured = capsys.readouterr()
    data = json.loads(captured.out)
    assert data["version"] == "2.1.0"
    assert "$schema" in data
    assert len(data["runs"]) == 1
    run = data["runs"][0]
    assert run["tool"]["driver"]["name"] == "secret-scanner"
    assert len(run["results"]) >= 1

    result = run["results"][0]
    assert result["ruleId"] == "github-pat-classic"
    assert result["level"] == "error"
    assert "locations" in result
    location = result["locations"][0]["physicalLocation"]
    assert "leaked.env" in location["artifactLocation"]["uri"]
    assert location["region"]["startLine"] == 1
    assert "properties" in result
    assert "maskedSecret" in result["properties"]
    # Verify zero-leakage masking: raw secret is not in SARIF output
    assert "fake12345678901234567890123456789012" not in captured.out


def test_cli_sarif_output_to_file(tmp_path: Path):
    (tmp_path / "leaked.env").write_text(f"AWS_KEY={FAKE_AWS_KEY}\n", encoding="utf-8")
    sarif_file = tmp_path / "scan_results.sarif"

    code = main([str(tmp_path), "--format", "sarif", "--output", str(sarif_file)])
    assert code == 1
    assert sarif_file.exists()

    data = json.loads(sarif_file.read_text(encoding="utf-8"))
    assert data["version"] == "2.1.0"
    assert len(data["runs"][0]["results"]) >= 1
    assert data["runs"][0]["results"][0]["ruleId"] == "aws-access-key-id"


def test_cli_error_invalid_path():
    code = main(["/non/existent/path/that/cannot/exist/xyz_123"])
    assert code == 2


def test_cli_allowlist_suppresses_findings(tmp_path: Path, capsys):
    (tmp_path / "test_fixture.py").write_text(
        f"AWS_KEY='{FAKE_AWS_KEY}' # nosec\n", encoding="utf-8"
    )
    code = main([str(tmp_path)])
    assert code == 0
    captured = capsys.readouterr()
    assert "[PASSED]" in captured.out
