"""
Tests for PreCommitScanner inspecting staged changes.
"""

from pathlib import Path
import subprocess  # nosec B404
from secret_scanner.matcher import ContentMatcher
from secret_scanner.rules import RuleEngine
from secret_scanner.scanner import PreCommitScanner
from tests.conftest import FAKE_GH_CLASSIC


def init_git_repo(path: Path) -> None:
    subprocess.run(["git", "init"], cwd=str(path), check=True, capture_output=True)  # nosec B603 B607
    subprocess.run(  # nosec B603 B607
        ["git", "config", "user.name", "PreCommitTest"],
        cwd=str(path),
        check=True,
        capture_output=True,
    )
    subprocess.run(  # nosec B603 B607
        ["git", "config", "user.email", "precommit@example.com"],
        cwd=str(path),
        check=True,
        capture_output=True,
    )


def test_pre_commit_scanner_catches_staged_secret(tmp_path: Path, default_engine: RuleEngine):
    init_git_repo(tmp_path)

    # Create and stage a file containing a fake secret
    staged_file = tmp_path / "staged_service.py"
    staged_file.write_text(f"GITHUB_TOKEN = '{FAKE_GH_CLASSIC}'\n", encoding="utf-8")
    subprocess.run(
        ["git", "add", "staged_service.py"], cwd=str(tmp_path), check=True, capture_output=True
    )  # nosec

    matcher = ContentMatcher(rule_engine=default_engine)
    scanner = PreCommitScanner(matcher=matcher)
    summary = scanner.scan(target_path=tmp_path)

    assert summary.total_findings == 1
    assert summary.findings[0].rule_id == "github-pat-classic"
    assert summary.findings[0].file_path == "staged_service.py"


def test_pre_commit_scanner_clean_stage(tmp_path: Path, default_engine: RuleEngine):
    init_git_repo(tmp_path)

    clean_file = tmp_path / "clean.py"
    clean_file.write_text("x = 42\n", encoding="utf-8")
    subprocess.run(["git", "add", "clean.py"], cwd=str(tmp_path), check=True, capture_output=True)  # nosec B603 B607

    matcher = ContentMatcher(rule_engine=default_engine)
    scanner = PreCommitScanner(matcher=matcher)
    summary = scanner.scan(target_path=tmp_path)

    assert summary.total_findings == 0


def test_pre_commit_hooks_definition_schema():
    """Verify that .pre-commit-hooks.yaml defines valid hook metadata with pass_filenames: false."""
    import yaml
    hooks_file = Path(__file__).parent.parent / ".pre-commit-hooks.yaml"
    assert hooks_file.exists()

    data = yaml.safe_load(hooks_file.read_text(encoding="utf-8"))
    assert isinstance(data, list)
    assert len(data) >= 1

    hook = data[0]
    assert hook["id"] == "secret-scanner"
    assert hook["entry"] == "secret-scanner --pre-commit"
    assert hook["language"] == "python"
    assert hook["pass_filenames"] is False
    assert hook["require_serial"] is True


def test_pre_commit_config_definition_schema():
    """Verify that .pre-commit-config.yaml defines valid repositories and hooks."""
    import yaml
    config_file = Path(__file__).parent.parent / ".pre-commit-config.yaml"
    assert config_file.exists()

    data = yaml.safe_load(config_file.read_text(encoding="utf-8"))
    assert isinstance(data, dict)
    assert "repos" in data
    repo_list = data["repos"]
    assert len(repo_list) >= 1

    local_repo = next((r for r in repo_list if r.get("repo") == "local"), None)
    assert local_repo is not None
    local_hook = local_repo["hooks"][0]
    assert local_hook["id"] == "secret-scanner"
    assert local_hook["pass_filenames"] is False
