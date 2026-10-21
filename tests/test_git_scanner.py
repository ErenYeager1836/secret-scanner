"""
Tests for GitHistoryScanner checking commit histories for historical secret leaks.
"""

from pathlib import Path
import subprocess  # nosec B404
from secret_scanner.matcher import ContentMatcher
from secret_scanner.rules import RuleEngine
from secret_scanner.scanner import GitHistoryScanner
from tests.conftest import FAKE_AWS_KEY


def init_git_repo(path: Path) -> None:
    subprocess.run(["git", "init"], cwd=str(path), check=True, capture_output=True)  # nosec B603 B607
    subprocess.run(  # nosec B603 B607
        ["git", "config", "user.name", "ScannerTest"],
        cwd=str(path),
        check=True,
        capture_output=True,
    )
    subprocess.run(  # nosec B603 B607
        ["git", "config", "user.email", "test@example.com"],
        cwd=str(path),
        check=True,
        capture_output=True,
    )


def test_git_history_scanner_detects_leaks_in_commits(tmp_path: Path, default_engine: RuleEngine):
    init_git_repo(tmp_path)

    # 1. Commit a clean file
    file1 = tmp_path / "hello.py"
    file1.write_text("print('clean initial commit')", encoding="utf-8")
    subprocess.run(["git", "add", "hello.py"], cwd=str(tmp_path), check=True, capture_output=True)  # nosec
    subprocess.run(
        ["git", "commit", "-m", "init"], cwd=str(tmp_path), check=True, capture_output=True
    )  # nosec

    # 2. Commit a file with a leaked fake secret
    file2 = tmp_path / "creds.py"
    file2.write_text(f"AWS_KEY = '{FAKE_AWS_KEY}'\n", encoding="utf-8")
    subprocess.run(["git", "add", "creds.py"], cwd=str(tmp_path), check=True, capture_output=True)  # nosec
    subprocess.run(
        ["git", "commit", "-m", "add creds"], cwd=str(tmp_path), check=True, capture_output=True
    )  # nosec

    # 3. Delete the file in a subsequent commit (secret removed from working tree, but lives in history!)
    file2.unlink()
    subprocess.run(["git", "add", "creds.py"], cwd=str(tmp_path), check=True, capture_output=True)  # nosec
    subprocess.run(
        ["git", "commit", "-m", "remove creds"], cwd=str(tmp_path), check=True, capture_output=True
    )  # nosec

    # Verify working tree has NO creds.py
    assert not file2.exists()

    matcher = ContentMatcher(rule_engine=default_engine)
    scanner = GitHistoryScanner(matcher=matcher)
    summary = scanner.scan(target_path=tmp_path)

    assert summary.commits_scanned >= 2
    assert summary.total_findings >= 1

    finding = summary.findings[0]
    assert finding.rule_id == "aws-access-key-id"
    assert finding.commit_hash is not None
    assert "ScannerTest" in finding.commit_author
    assert "AK" in finding.masked_secret
    assert "OSFODNN7EXA" not in finding.masked_secret
