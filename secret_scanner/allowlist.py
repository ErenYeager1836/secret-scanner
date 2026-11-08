"""
Allowlist management for suppressing known false positives, test fixtures, and ignored paths.
"""

from __future__ import annotations

import fnmatch
import hashlib
import json
from pathlib import Path
import re
from typing import Any, Dict, List, Optional, Set

import yaml

from secret_scanner.models import Finding


class Allowlist:
    """
    Evaluates whether a finding should be suppressed based on path globs,
    rule IDs, secret hashes, regexes, or inline ignore directives.
    """

    def __init__(
        self,
        paths: Optional[List[str]] = None,
        rule_paths: Optional[Dict[str, List[str]]] = None,
        secret_hashes: Optional[Set[str]] = None,
        fingerprints: Optional[Set[str]] = None,
        regexes: Optional[List[str]] = None,
    ) -> None:
        self.paths: List[str] = paths or []
        self.rule_paths: Dict[str, List[str]] = rule_paths or {}
        self.secret_hashes: Set[str] = secret_hashes or set()
        self.fingerprints: Set[str] = fingerprints or set()
        self.regexes: List[re.Pattern] = [re.compile(p) for p in (regexes or [])]

    def is_path_ignored(self, file_path: str) -> bool:
        """Checks if a file path matches any global ignore globs."""
        norm_path = file_path.replace("\\", "/")
        # Strip leading ./ if present
        if norm_path.startswith("./"):
            norm_path = norm_path[2:]

        for pattern in self.paths:
            norm_pat = pattern.replace("\\", "/")
            if norm_pat.startswith("./"):
                norm_pat = norm_pat[2:]
            # Support direct fnmatch, directory prefix matches, and bare directory names
            if fnmatch.fnmatch(norm_path, norm_pat):
                return True
            if norm_pat.endswith("/") and norm_path.startswith(norm_pat):
                return True
            if norm_path.startswith(norm_pat + "/"):
                return True
            if fnmatch.fnmatch(Path(norm_path).name, norm_pat):
                return True
        return False

    def is_ignored(self, finding: Finding, raw_secret: str = "") -> bool:
        """
        Determines if a finding should be suppressed.
        Checks file path, rule+path, raw secret hash, finding fingerprint, regexes, and inline directives.
        """
        # 1. Global path ignore
        if self.is_path_ignored(finding.file_path):
            return True

        # 2. Rule-specific path ignore
        if finding.rule_id in self.rule_paths:
            norm_path = finding.file_path.replace("\\", "/")
            for pattern in self.rule_paths[finding.rule_id]:
                norm_pat = pattern.replace("\\", "/")
                if fnmatch.fnmatch(norm_path, norm_pat) or fnmatch.fnmatch(Path(norm_path).name, norm_pat):
                    return True

        # 3. Secret hash ignore (SHA-256 of the raw secret token itself)
        if raw_secret:
            secret_hash = hashlib.sha256(raw_secret.encode("utf-8")).hexdigest()
            if secret_hash in self.secret_hashes:
                return True

        # 4. Finding fingerprint ignore (SHA-256 of rule:file:line:commit)
        if finding.fingerprint and finding.fingerprint in self.fingerprints:
            return True

        # 5. Regex ignore on raw secret or line content
        for pattern in self.regexes:
            if raw_secret and pattern.search(raw_secret):
                return True
            if pattern.search(finding.line_content):
                return True

        # 6. Inline comment ignore directives in line_content
        line = finding.line_content.lower()
        if "nosec" in line or "secret-scanner:ignore" in line or "pragma: allowlist secret" in line:
            return True

        return False


def load_allowlist_from_file(path: str | Path) -> Allowlist:
    """Loads an allowlist from a .secretsignore file or a JSON/YAML file."""
    file_path = Path(path)
    if not file_path.exists():
        return Allowlist()

    content = file_path.read_text(encoding="utf-8")
    suffix = file_path.suffix.lower()

    if suffix in [".yaml", ".yml", ".json"]:
        try:
            data: Any = (
                json.loads(content)
                if suffix == ".json"
                else yaml.safe_load(content)
            )
            if isinstance(data, dict):
                return Allowlist(
                    paths=list(data.get("paths", [])),
                    rule_paths=dict(data.get("rules", {})),
                    secret_hashes=set(data.get("hashes", [])),
                    fingerprints=set(data.get("fingerprints", [])),
                    regexes=list(data.get("regexes", [])),
                )
        except Exception:
            # Fall through to line-by-line parsing if structured parsing fails
            pass

    # Line-by-line .secretsignore parser
    paths: List[str] = []
    rule_paths: Dict[str, List[str]] = {}
    secret_hashes: Set[str] = set()
    fingerprints: Set[str] = set()
    regexes: List[str] = []

    for line in content.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue

        if line.startswith("rule:"):
            parts = line[5:].split(":", 1)
            if len(parts) == 2:
                rule_id, p = parts[0].strip(), parts[1].strip()
                rule_paths.setdefault(rule_id, []).append(p)
        elif line.startswith("hash:"):
            secret_hashes.add(line[5:].strip())
        elif line.startswith("fingerprint:"):
            fingerprints.add(line[12:].strip())
        elif line.startswith("regex:"):
            regexes.append(line[6:].strip())
        else:
            paths.append(line)

    return Allowlist(
        paths=paths,
        rule_paths=rule_paths,
        secret_hashes=secret_hashes,
        fingerprints=fingerprints,
        regexes=regexes,
    )


def find_default_allowlist(target_dir: str | Path) -> Allowlist:
    """Looks for standard allowlist files in the target directory (.secretsignore, .secret-scanner.yaml)."""
    base = Path(target_dir)
    candidates = [
        base / ".secretsignore",
        base / ".secretignore",
        base / ".secret-scanner.yaml",
        base / ".secret-scanner.yml",
        base / ".secret-scanner.json",
    ]
    for c in candidates:
        if c.is_file():
            return load_allowlist_from_file(c)
    return Allowlist()
