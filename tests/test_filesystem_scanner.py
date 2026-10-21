"""
Tests for DirectoryScanner over filesystem paths.
"""

from pathlib import Path
from secret_scanner.matcher import ContentMatcher
from secret_scanner.rules import RuleEngine
from secret_scanner.scanner import DirectoryScanner
from tests.conftest import FAKE_AWS_KEY, FAKE_GH_CLASSIC


def test_directory_scanner_clean_tree(tmp_path: Path, default_engine: RuleEngine):
    (tmp_path / "app.py").write_text("print('Hello world')", encoding="utf-8")
    (tmp_path / "README.md").write_text("# Project", encoding="utf-8")

    matcher = ContentMatcher(rule_engine=default_engine)
    scanner = DirectoryScanner(matcher=matcher)
    summary = scanner.scan(target_path=tmp_path)

    assert summary.files_scanned == 2
    assert summary.total_findings == 0


def test_directory_scanner_detects_leaks(tmp_path: Path, default_engine: RuleEngine):
    secret_file = tmp_path / "secrets.env"
    secret_file.write_text(
        f"AWS_KEY={FAKE_AWS_KEY}\nGITHUB_PAT={FAKE_GH_CLASSIC}\n",
        encoding="utf-8",
    )
    matcher = ContentMatcher(rule_engine=default_engine)
    scanner = DirectoryScanner(matcher=matcher)
    summary = scanner.scan(target_path=tmp_path)

    assert summary.total_findings >= 2
    rule_ids = [f.rule_id for f in summary.findings]
    assert "aws-access-key-id" in rule_ids
    assert "github-pat-classic" in rule_ids


def test_directory_scanner_ignores_binary_files(tmp_path: Path, default_engine: RuleEngine):
    binary_file = tmp_path / "image.bin"
    # Null bytes + fake secret pattern
    binary_file.write_bytes(b"\x00\x01\x02" + FAKE_AWS_KEY.encode() + b"\x00")

    matcher = ContentMatcher(rule_engine=default_engine)
    scanner = DirectoryScanner(matcher=matcher)
    summary = scanner.scan(target_path=tmp_path)

    # Binary file should be skipped
    assert summary.total_findings == 0


def test_directory_scanner_single_file(tmp_path: Path, default_engine: RuleEngine):
    target_file = tmp_path / "config.py"
    target_file.write_text(f"API_KEY='{FAKE_GH_CLASSIC}'", encoding="utf-8")

    matcher = ContentMatcher(rule_engine=default_engine)
    scanner = DirectoryScanner(matcher=matcher)
    summary = scanner.scan(target_path=target_file)

    assert summary.files_scanned == 1
    assert summary.total_findings == 1
