"""
Rule loading and validation from JSON and YAML sources.
"""

from __future__ import annotations

import json
from pathlib import Path
import re
from typing import Any, Dict, List, Optional, Tuple

import yaml

from secret_scanner.models import Rule


class RuleValidationError(Exception):
    """Raised when a rule definition file contains invalid schema or uncompilable regex."""
    pass


def parse_rule_dict(data: Dict[str, Any]) -> Rule:
    """Validates and parses a single dictionary into a Rule object."""
    required = ["id", "name", "pattern"]
    for field in required:
        if field not in data or not data[field]:
            raise RuleValidationError(f"Rule missing required field '{field}': {data}")

    pattern_str = str(data["pattern"])
    try:
        re.compile(pattern_str)
    except re.error as err:
        raise RuleValidationError(f"Invalid regex pattern in rule '{data['id']}': {err}") from err

    threshold = data.get("entropy_threshold")
    if threshold is not None:
        try:
            threshold = float(threshold)
        except (ValueError, TypeError) as err:
            raise RuleValidationError(
                f"Invalid entropy_threshold for rule '{data['id']}': {err}"
            ) from err

    return Rule(
        id=str(data["id"]),
        name=str(data["name"]),
        description=str(data.get("description", "")),
        pattern=pattern_str,
        severity=str(data.get("severity", "HIGH")).upper(),
        entropy_threshold=threshold,
        secret_group=int(data.get("secret_group", 0)),
        tags=list(data.get("tags", [])),
    )


def load_rules_from_file(path: str | Path) -> List[Rule]:
    """Loads a list of Rule objects from a YAML or JSON file."""
    file_path = Path(path)
    if not file_path.exists():
        raise FileNotFoundError(f"Rules file not found: {file_path}")

    content = file_path.read_text(encoding="utf-8")
    raw_rules: Any = None

    if file_path.suffix.lower() == ".json":
        try:
            raw_rules = json.loads(content)
        except json.JSONDecodeError as err:
            raise RuleValidationError(f"Failed to parse JSON rules from {file_path}: {err}") from err
    else:
        # Default to YAML parser (which also parses valid JSON)
        try:
            raw_rules = yaml.safe_load(content)
        except yaml.YAMLError as err:
            raise RuleValidationError(f"Failed to parse YAML rules from {file_path}: {err}") from err

    if not isinstance(raw_rules, list):
        raise RuleValidationError(f"Expected a top-level list of rules in {file_path}, got {type(raw_rules).__name__}")

    return [parse_rule_dict(item) for item in raw_rules]


def get_default_rules_path() -> Path:
    """Returns the path to the bundled default rules JSON file."""
    return Path(__file__).parent / "default_rules.json"


def load_default_rules() -> List[Rule]:
    """Loads the bundled default rules."""
    return load_rules_from_file(get_default_rules_path())


class CompiledRule:
    """Wraps a Rule with its precompiled regular expression."""
    def __init__(self, rule: Rule) -> None:
        self.rule = rule
        self.regex = re.compile(rule.pattern)


class RuleEngine:
    """Holds compiled rules and manages execution across target content."""
    def __init__(self, rules: Optional[List[Rule]] = None) -> None:
        self.rules: List[Rule] = rules if rules is not None else load_default_rules()
        self.compiled: List[CompiledRule] = [CompiledRule(r) for r in self.rules]

    def add_rules(self, extra_rules: List[Rule]) -> None:
        for r in extra_rules:
            self.rules.append(r)
            self.compiled.append(CompiledRule(r))

    def get_compiled(self) -> List[Tuple[Rule, re.Pattern]]:
        return [(cr.rule, cr.regex) for cr in self.compiled]
