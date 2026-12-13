"""
Tests for ORKS key detection (checksum-confirmed) and the --revoke-orks hook.
"""

import secrets
import sys
import types
from pathlib import Path

from secret_scanner.cli import main
from secret_scanner.matcher import ContentMatcher
from secret_scanner.orks import BASE62, is_valid_orks_key, orks_checksum


def make_key(issuer: str = "api.example.com", tag: str = "") -> str:
    prefix = "or" + "ks" + (f"-{tag}" if tag else "")
    secret = "".join(secrets.choice(BASE62) for _ in range(27))
    body = f"{prefix}_{issuer}_{secret}"
    return f"{body}_{orks_checksum(body)}"


def test_checksum_matches_spec_vectors():
    assert orks_checksum("0" * 27) == "2MvMGi"
    body = "or" + "ks_api.example.com_4Zq9mLpX2vR7tK1sB8nW3cD6fH0jY5aE"
    assert orks_checksum(body) == "15KzgI"
    # The published example key is skipped on purpose.
    assert not is_valid_orks_key(body + "_15KzgI")


def test_valid_and_invalid_keys():
    key = make_key()
    assert is_valid_orks_key(key)
    assert is_valid_orks_key("secret-token:" + key)
    assert not is_valid_orks_key(key[:-1] + ("0" if key[-1] != "0" else "1"))


def test_matcher_reports_only_checksum_valid_keys(default_engine):
    matcher = ContentMatcher(rule_engine=default_engine, enable_entropy=False)
    good, bad = make_key(), make_key()
    bad = bad[:-1] + ("0" if bad[-1] != "0" else "1")
    findings = matcher.scan_line(f'KEY = "{good}"  # and {bad}', 3, "config.py")
    orks = [f for f in findings if f.rule_id == "orks-key"]
    assert len(orks) == 1
    assert orks[0].severity == "CRITICAL"
    assert good not in orks[0].masked_secret
    assert list(matcher.orks_keys) == [good]


def test_revoke_orks_dry_run(tmp_path: Path, capsys, monkeypatch):
    key = make_key(tag="live")
    (tmp_path / "settings.py").write_text(f"TOKEN = '{key}'\n", encoding="utf-8")
    calls = []

    class Outcome:
        def __init__(self, **kw):
            self.__dict__.update(kw)

    class FakeReporter:
        def __init__(self, reporter_contact=None):
            self.contact = reporter_contact

        def revoke(self, k, dry_run, location):
            calls.append((k, dry_run, location))
            return Outcome(
                action=types.SimpleNamespace(value="dry_run"), key_redacted="orks-live_…",
                location=location, mode_applied=None, hard_revoke_at=None,
                detail="would POST", ok=True,
            )

    module = types.ModuleType("orkskit.reporter")
    module.Reporter = FakeReporter
    monkeypatch.setitem(sys.modules, "orkskit", types.ModuleType("orkskit"))
    monkeypatch.setitem(sys.modules, "orkskit.reporter", module)

    code = main([str(tmp_path), "--no-entropy", "--format", "json", "--revoke-orks"])
    assert code == 1
    assert len(calls) == 1
    found_key, dry_run, location = calls[0]
    assert (found_key, dry_run) == (key, True)
    assert location.endswith("settings.py:1")
    err = capsys.readouterr().err
    assert "dry run" in err
    assert key not in err


def test_revoke_orks_without_orkskit(tmp_path: Path, capsys, monkeypatch):
    (tmp_path / "a.py").write_text(f"k = '{make_key()}'\n", encoding="utf-8")
    monkeypatch.setitem(sys.modules, "orkskit.reporter", None)
    main([str(tmp_path), "--no-entropy", "--revoke-orks"])
    assert "needs orkskit" in capsys.readouterr().err
