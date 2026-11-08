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


def test_git_history_scanner_clean_repo(tmp_path: Path, default_engine: RuleEngine):
    """Verify that a clean git history produces 0 findings."""
    init_git_repo(tmp_path)
    (tmp_path / "app.py").write_text("print('hello world')\n", encoding="utf-8")
    subprocess.run(["git", "add", "app.py"], cwd=str(tmp_path), check=True, capture_output=True)  # nosec
    subprocess.run(["git", "commit", "-m", "init"], cwd=str(tmp_path), check=True, capture_output=True)  # nosec

    (tmp_path / "utils.py").write_text("def add(a, b): return a + b\n", encoding="utf-8")
    subprocess.run(["git", "add", "utils.py"], cwd=str(tmp_path), check=True, capture_output=True)  # nosec
    subprocess.run(["git", "commit", "-m", "add utils"], cwd=str(tmp_path), check=True, capture_output=True)  # nosec

    matcher = ContentMatcher(rule_engine=default_engine)
    scanner = GitHistoryScanner(matcher=matcher)
    summary = scanner.scan(target_path=tmp_path)

    assert summary.total_findings == 0
    assert summary.commits_scanned == 2


def test_git_history_scanner_max_commits_bounding(tmp_path: Path, default_engine: RuleEngine):
    """Verify that --max-commits limits historical traversal depth."""
    init_git_repo(tmp_path)

    # Commit 1: Clean
    (tmp_path / "file.py").write_text("v = 1\n", encoding="utf-8")
    subprocess.run(["git", "add", "file.py"], cwd=str(tmp_path), check=True, capture_output=True)  # nosec
    subprocess.run(["git", "commit", "-m", "commit 1"], cwd=str(tmp_path), check=True, capture_output=True)  # nosec

    # Commit 2: Leaked secret
    (tmp_path / "file.py").write_text(f"AWS_KEY = '{FAKE_AWS_KEY}'\n", encoding="utf-8")
    subprocess.run(["git", "add", "file.py"], cwd=str(tmp_path), check=True, capture_output=True)  # nosec
    subprocess.run(
        ["git", "commit", "-m", "commit 2 with leak"],
        cwd=str(tmp_path), check=True, capture_output=True,
    )  # nosec

    # Commit 3: Clean edit overwriting file
    (tmp_path / "file.py").write_text("v = 3\n", encoding="utf-8")
    subprocess.run(["git", "add", "file.py"], cwd=str(tmp_path), check=True, capture_output=True)  # nosec
    subprocess.run(
        ["git", "commit", "-m", "commit 3 clean"],
        cwd=str(tmp_path), check=True, capture_output=True,
    )  # nosec

    # Commit 4: Another clean edit
    (tmp_path / "file.py").write_text("v = 4\n", encoding="utf-8")
    subprocess.run(["git", "add", "file.py"], cwd=str(tmp_path), check=True, capture_output=True)  # nosec
    subprocess.run(
        ["git", "commit", "-m", "commit 4 clean"],
        cwd=str(tmp_path), check=True, capture_output=True,
    )  # nosec

    matcher = ContentMatcher(rule_engine=default_engine)
    scanner = GitHistoryScanner(matcher=matcher)

    # Scan only latest 1 commit (commit 4): leak in commit 2 should not be reached
    summary_limited = scanner.scan(target_path=tmp_path, max_commits=1)
    assert summary_limited.commits_scanned == 1
    assert summary_limited.total_findings == 0

    # Scan 3 commits (reaches commit 2): leak must be flagged
    summary_depth = scanner.scan(target_path=tmp_path, max_commits=3)
    assert summary_depth.commits_scanned >= 3
    assert summary_depth.total_findings == 1


def test_git_history_scanner_non_git_directory_raises_error(tmp_path: Path, default_engine: RuleEngine):
    """Verify scanning a non-git directory raises a descriptive ValueError."""
    import pytest
    matcher = ContentMatcher(rule_engine=default_engine)
    scanner = GitHistoryScanner(matcher=matcher)

    with pytest.raises(ValueError, match="not a git repository"):
        scanner.scan(target_path=tmp_path)


def test_git_history_scanner_respects_allowlist(tmp_path: Path, default_engine: RuleEngine):
    """Verify that allowlist rules suppress findings during git commit history scanning."""
    from secret_scanner.allowlist import Allowlist

    init_git_repo(tmp_path)
    (tmp_path / "fixtures").mkdir()
    fixture_file = tmp_path / "fixtures" / "mock_creds.py"
    fixture_file.write_text(f"AWS_KEY = '{FAKE_AWS_KEY}'\n", encoding="utf-8")
    subprocess.run(
        ["git", "add", "fixtures/mock_creds.py"],
        cwd=str(tmp_path), check=True, capture_output=True,
    )  # nosec
    subprocess.run(
        ["git", "commit", "-m", "add mock fixtures"],
        cwd=str(tmp_path), check=True, capture_output=True,
    )  # nosec

    # Configure allowlist to ignore fixtures/**
    allowlist = Allowlist(paths=["fixtures/**"])
    matcher = ContentMatcher(rule_engine=default_engine, allowlist=allowlist)
    scanner = GitHistoryScanner(matcher=matcher)

    summary = scanner.scan(target_path=tmp_path)
    assert summary.total_findings == 0
