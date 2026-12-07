"""
Tests for rule loading, validation, and compilation.
"""

from pathlib import Path
import pytest

from secret_scanner.rules import (
    RuleEngine,
    RuleValidationError,
    load_default_rules,
    load_rules_from_file,
    parse_rule_dict,
)


def test_load_default_rules():
    rules = load_default_rules()
    assert len(rules) >= 10
    rule_ids = [r.id for r in rules]
    assert "aws-access-key-id" in rule_ids
    assert "github-pat-classic" in rule_ids
    assert "private-key-header" in rule_ids


def test_default_rules_json_and_yaml_are_in_sync():
    """The repo ships default_rules.json (used at runtime, see get_default_rules_path())
    and default_rules.yaml (a human-readable mirror referenced by the README's custom-rules
    docs). The two must define the same rule set, or anyone using the YAML file as a
    starting template silently loses detection coverage that the JSON defaults have."""
    rules_dir = Path(__file__).parent.parent / "secret_scanner" / "rules"
    json_rules = {r.id: r for r in load_rules_from_file(rules_dir / "default_rules.json")}
    yaml_rules = {r.id: r for r in load_rules_from_file(rules_dir / "default_rules.yaml")}

    assert json_rules.keys() == yaml_rules.keys(), (
        f"default_rules.json and default_rules.yaml define different rule IDs: "
        f"only in json={json_rules.keys() - yaml_rules.keys()}, "
        f"only in yaml={yaml_rules.keys() - json_rules.keys()}"
    )
    for rule_id, j_rule in json_rules.items():
        y_rule = yaml_rules[rule_id]
        assert j_rule.pattern == y_rule.pattern, f"pattern mismatch for rule '{rule_id}'"
        assert j_rule.severity == y_rule.severity, f"severity mismatch for rule '{rule_id}'"


def test_rule_engine_compilation(default_engine: RuleEngine):
    compiled = default_engine.get_compiled()
    assert len(compiled) == len(default_engine.rules)
    for rule, regex in compiled:
        assert regex is not None
        assert rule.id is not None


def test_load_custom_json_rules(tmp_path: Path):
    rules_file = tmp_path / "custom.json"
    rules_file.write_text(
        """
        [
          {
            "id": "internal-corp-token",
            "name": "Internal Corp Token",
            "description": "Internal test token",
            "pattern": "\\\\b(CORP_[A-Z0-9]{20})\\\\b",
            "severity": "CRITICAL"
          }
        ]
        """,
        encoding="utf-8",
    )
    loaded = load_rules_from_file(rules_file)
    assert len(loaded) == 1
    assert loaded[0].id == "internal-corp-token"
    assert loaded[0].severity == "CRITICAL"


def test_load_custom_yaml_rules(tmp_path: Path):
    rules_file = tmp_path / "custom.yaml"
    rules_file.write_text(
        """
        - id: dev-api-key
          name: Dev API Key
          description: Developer testing key
          pattern: "\\\\b(DEVKEY_[a-z0-9]{16})\\\\b"
          severity: HIGH
        """,
        encoding="utf-8",
    )
    loaded = load_rules_from_file(rules_file)
    assert len(loaded) == 1
    assert loaded[0].id == "dev-api-key"


def test_invalid_rule_missing_fields():
    with pytest.raises(RuleValidationError, match="missing required field"):
        parse_rule_dict({"id": "broken", "name": "Broken"})


def test_invalid_rule_bad_regex():
    with pytest.raises(RuleValidationError, match="Invalid regex pattern"):
        parse_rule_dict({"id": "bad-regex", "name": "Bad", "pattern": "[unclosed("})


def test_invalid_rule_bad_entropy():
    with pytest.raises(RuleValidationError, match="Invalid entropy_threshold"):
        parse_rule_dict({
            "id": "bad-entropy",
            "name": "Bad",
            "pattern": "test",
            "entropy_threshold": "not-a-number",
        })
