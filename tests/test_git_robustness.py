"""
Regression tests: git configuration and unusual paths must not hide secrets.

Each case here used to make the history or pre-commit scanner report a clean result
while a secret sat in the scanned commits.
"""

from pathlib import Path
import subprocess  # nosec B404

import pytest

from secret_scanner.gitdiff import iter_added_lines, unquote_path
from secret_scanner.matcher import ContentMatcher
from secret_scanner.rules import RuleEngine
from secret_scanner.scanner import GitHistoryScanner, PreCommitScanner
from tests.conftest import FAKE_AWS_KEY, FAKE_GH_CLASSIC


def git(path: Path, *args: str) -> None:
    subprocess.run(["git", *args], cwd=str(path), check=True, capture_output=True)  # nosec B603 B607


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    git(tmp_path, "init", "-q")
    git(tmp_path, "config", "user.name", "Robustness")
    git(tmp_path, "config", "user.email", "robust@example.com")
    return tmp_path


def history(repo: Path, engine: RuleEngine):
    return GitHistoryScanner(ContentMatcher(rule_engine=engine)).scan(repo)


def staged(repo: Path, engine: RuleEngine):
    return PreCommitScanner(ContentMatcher(rule_engine=engine)).scan(repo)


HOSTILE_CONFIG = [
    ("color.ui", "always"),
    ("color.diff", "always"),
    ("diff.mnemonicPrefix", "true"),
    ("diff.noprefix", "true"),
    ("log.showSignature", "true"),
]


@pytest.mark.parametrize("key,value", HOSTILE_CONFIG)
def test_history_scan_ignores_output_changing_config(repo, default_engine, key, value):
    (repo / "creds.py").write_text(f"KEY = '{FAKE_AWS_KEY}'\n", encoding="utf-8")
    git(repo, "add", "creds.py")
    git(repo, "commit", "-qm", "leak")
    git(repo, "config", key, value)

    summary = history(repo, default_engine)

    assert [(f.file_path, f.line_number) for f in summary.findings if f.rule_id == "aws-access-key-id"] == [
        ("creds.py", 1)
    ]
    assert summary.commits_scanned == 1


@pytest.mark.parametrize("key,value", HOSTILE_CONFIG)
def test_pre_commit_scan_ignores_output_changing_config(repo, default_engine, key, value):
    git(repo, "config", key, value)
    (repo / "creds.py").write_text(f"KEY = '{FAKE_AWS_KEY}'\n", encoding="utf-8")
    git(repo, "add", "creds.py")

    summary = staged(repo, default_engine)

    assert any(f.file_path == "creds.py" for f in summary.findings)


def test_external_diff_driver_cannot_replace_the_patch(repo, default_engine):
    git(repo, "config", "diff.external", "true")
    (repo / "creds.py").write_text(f"KEY = '{FAKE_AWS_KEY}'\n", encoding="utf-8")
    git(repo, "add", "creds.py")

    assert staged(repo, default_engine).findings


@pytest.mark.parametrize("name", ["café.py", "with space.py", 'quote"d.py', "tab\there.py"])
def test_history_scan_finds_secrets_in_quoted_paths(repo, default_engine, name):
    # A skipped lockfile sorts before the secret file: the old parser kept the lockfile
    # as the "current file" when it could not read the quoted header, and skipped the leak.
    (repo / "a-package-lock.json").write_text("{}\n", encoding="utf-8")
    (repo / "Cargo.lock").write_text("x\n", encoding="utf-8")
    (repo / name).write_text(f"token = '{FAKE_GH_CLASSIC}'\n", encoding="utf-8")
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "leak")

    files = {f.file_path for f in history(repo, default_engine).findings}

    assert name in files


def test_added_line_that_looks_like_a_header_is_content(repo, default_engine):
    (repo / "notes.txt").write_text(f"++ b/fake.txt {FAKE_AWS_KEY}\n", encoding="utf-8")
    git(repo, "add", "notes.txt")
    git(repo, "commit", "-qm", "c")

    findings = history(repo, default_engine).findings

    assert {(f.file_path, f.line_number) for f in findings} >= {("notes.txt", 1)}


def test_unquote_path_decodes_octal_utf8_and_escapes():
    assert unquote_path('"caf\\303\\251.txt"') == "café.txt"
    assert unquote_path('"a\\tb\\"c\\\\d"') == 'a\tb"c\\d'
    assert unquote_path("plain.txt") == "plain.txt"


def test_iter_added_lines_skips_deleted_files_and_counts_lines():
    patch = [
        "\x1edeadbeefcafebabe\x1fA <a@b>\x1fdate\n",
        "diff --git a/gone.txt b/gone.txt\n",
        "--- a/gone.txt\n",
        "+++ /dev/null\n",
        "@@ -1 +0,0 @@\n",
        "-secret\n",
        "diff --git a/x.txt b/x.txt\n",
        "--- a/x.txt\n",
        "+++ b/x.txt\n",
        "@@ -3,0 +4,2 @@\n",
        "+one\n",
        "+two\n",
    ]
    out = [(a.file_path, a.line_number, a.text, a.commit_hash) for a in iter_added_lines(patch)]
    assert out == [("x.txt", 4, "one", "deadbeef"), ("x.txt", 5, "two", "deadbeef")]
