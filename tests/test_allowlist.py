"""
Tests for allowlist evaluation and suppression rules.
"""

import hashlib
from pathlib import Path
from secret_scanner.allowlist import Allowlist, load_allowlist_from_file
from secret_scanner.models import Finding


def test_allowlist_path_glob():
    allowlist = Allowlist(paths=["tests/**", "*.test.js", "docs", "vendor/"])
    assert allowlist.is_path_ignored("tests/fixtures/secrets.py")
    assert allowlist.is_path_ignored("src/auth.test.js")
    assert allowlist.is_path_ignored("docs/architecture.md")
    assert allowlist.is_path_ignored("vendor/thirdparty/lib.py")
    assert not allowlist.is_path_ignored("src/auth.py")


def test_allowlist_rule_specific_path():
    allowlist = Allowlist(rule_paths={"aws-access-key-id": ["fixtures/*"]})
    f1 = Finding(
        rule_id="aws-access-key-id",
        rule_name="AWS Key",
        severity="CRITICAL",
        file_path="fixtures/test.json",
        line_number=1,
        masked_secret="AKIA****",
        line_content="AKIA****",
    )
    f2 = Finding(
        rule_id="aws-access-key-id",
        rule_name="AWS Key",
        severity="CRITICAL",
        file_path="src/main.py",
        line_number=1,
        masked_secret="AKIA****",
        line_content="AKIA****",
    )
    assert allowlist.is_ignored(f1)
    assert not allowlist.is_ignored(f2)


def test_allowlist_secret_hash():
    from tests.conftest import FAKE_AWS_KEY
    dummy_secret = FAKE_AWS_KEY
    secret_hash = hashlib.sha256(dummy_secret.encode()).hexdigest()
    allowlist = Allowlist(secret_hashes={secret_hash})

    finding = Finding(
        rule_id="aws-access-key-id",
        rule_name="AWS Key",
        severity="CRITICAL",
        file_path="src/client.py",
        line_number=1,
        masked_secret="AKIA****",
        line_content="AKIA****",
    )
    assert allowlist.is_ignored(finding, raw_secret=dummy_secret)
    assert not allowlist.is_ignored(finding, raw_secret="DIFFERENTSECRET")


def test_allowlist_inline_comment_directives():
    allowlist = Allowlist()
    f1 = Finding(
        rule_id="generic-password-assignment",
        rule_name="Password",
        severity="MEDIUM",
        file_path="src/config.py",
        line_number=5,
        masked_secret="****",
        line_content="password = 'my_test_password'  # nosec",
    )
    f2 = Finding(
        rule_id="generic-password-assignment",
        rule_name="Password",
        severity="MEDIUM",
        file_path="src/config.py",
        line_number=5,
        masked_secret="****",
        line_content="password = 'my_test_password'  # secret-scanner:ignore",
    )
    f3 = Finding(
        rule_id="generic-password-assignment",
        rule_name="Password",
        severity="MEDIUM",
        file_path="src/config.py",
        line_number=5,
        masked_secret="****",
        line_content="password = 'my_test_password'",
    )
    assert allowlist.is_ignored(f1)
    assert allowlist.is_ignored(f2)
    assert not allowlist.is_ignored(f3)


def test_allowlist_fingerprint():
    finding = Finding(
        rule_id="aws-access-key-id",
        rule_name="AWS Key",
        severity="CRITICAL",
        file_path="src/client.py",
        line_number=1,
        masked_secret="AKIA****",
        line_content="AKIA****",
    )
    allowlist = Allowlist(fingerprints={finding.fingerprint})
    assert allowlist.is_ignored(finding)

    other_finding = Finding(
        rule_id="aws-access-key-id",
        rule_name="AWS Key",
        severity="CRITICAL",
        file_path="src/other.py",
        line_number=2,
        masked_secret="AKIA****",
        line_content="AKIA****",
    )
    assert not allowlist.is_ignored(other_finding)


def test_load_allowlist_from_secretsignore_file(tmp_path: Path):
    ignore_file = tmp_path / ".secretsignore"
    ignore_file.write_text(
        """
        # Ignored files
        tests/*
        docs/**

        # Rule specific
        rule:slack-bot-token:examples/bot.py

        # Secret hash
        hash:1a5d44a2dca19669d72edf4c4f1c27c4c1ca4b4408fbb17f6ce4ad452d78ddb3

        # Finding fingerprint
        fingerprint:7750bc52db75218c

        # Regex
        regex:.*EXAMPLE.*
        """,
        encoding="utf-8",
    )
    allowlist = load_allowlist_from_file(ignore_file)
    assert "tests/*" in allowlist.paths
    assert "docs/**" in allowlist.paths
    assert "slack-bot-token" in allowlist.rule_paths
    assert "1a5d44a2dca19669d72edf4c4f1c27c4c1ca4b4408fbb17f6ce4ad452d78ddb3" in allowlist.secret_hashes
    assert "7750bc52db75218c" in allowlist.fingerprints
    assert len(allowlist.regexes) >= 1
