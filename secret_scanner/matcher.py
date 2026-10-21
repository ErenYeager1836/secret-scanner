"""
Detection engine matching lines against regex rules and Shannon entropy heuristics.
"""

from __future__ import annotations

from typing import List, Optional, Set

from secret_scanner.allowlist import Allowlist
from secret_scanner.entropy import (
    extract_high_entropy_tokens,
    mask_line_content,
    mask_secret,
    shannon_entropy,
)
from secret_scanner.models import Finding
from secret_scanner.rules import RuleEngine


class ContentMatcher:
    """Matches text content against configured detection rules and entropy filters."""

    def __init__(
        self,
        rule_engine: RuleEngine,
        allowlist: Optional[Allowlist] = None,
        enable_entropy: bool = True,
        entropy_threshold: float = 4.3,
    ) -> None:
        self.rule_engine = rule_engine
        self.allowlist = allowlist or Allowlist()
        self.enable_entropy = enable_entropy
        self.entropy_threshold = entropy_threshold

    def scan_line(
        self,
        line: str,
        line_number: int,
        file_path: str,
        commit_hash: Optional[str] = None,
        commit_author: Optional[str] = None,
        commit_date: Optional[str] = None,
    ) -> List[Finding]:
        """Scans a single line for regex-based and entropy-based secret leaks."""
        findings: List[Finding] = []
        flagged_raw_secrets: Set[str] = set()

        # 1. Regex Rule Matching
        for rule, regex in self.rule_engine.get_compiled():
            for match in regex.finditer(line):
                try:
                    raw_secret = match.group(rule.secret_group)
                except IndexError:
                    raw_secret = match.group(0)

                if not raw_secret:
                    continue

                entropy_val = shannon_entropy(raw_secret)

                # If rule requires a minimum entropy, gate on it
                if rule.entropy_threshold is not None:
                    if entropy_val < rule.entropy_threshold:
                        continue

                finding = Finding(
                    rule_id=rule.id,
                    rule_name=rule.name,
                    severity=rule.severity,
                    file_path=file_path,
                    line_number=line_number,
                    masked_secret=mask_secret(raw_secret),
                    line_content=mask_line_content(line, raw_secret),
                    entropy=entropy_val,
                    commit_hash=commit_hash,
                    commit_author=commit_author,
                    commit_date=commit_date,
                )

                if not self.allowlist.is_ignored(finding, raw_secret=raw_secret):
                    findings.append(finding)
                    flagged_raw_secrets.add(raw_secret)

        # 2. Standalone Shannon Entropy Analysis (if enabled)
        if self.enable_entropy:
            high_entropy_candidates = extract_high_entropy_tokens(
                line, threshold=self.entropy_threshold
            )
            for token, score in high_entropy_candidates:
                # Skip if already captured by a specialized regex rule
                if token in flagged_raw_secrets:
                    continue

                # Skip common dummy/example values
                if any(x in token.lower() for x in ["example", "fake", "placeholder", "dummy"]):
                    continue

                finding = Finding(
                    rule_id="high-entropy-secret",
                    rule_name="High-Entropy Secret / Token",
                    severity="HIGH",
                    file_path=file_path,
                    line_number=line_number,
                    masked_secret=mask_secret(token),
                    line_content=mask_line_content(line, token),
                    entropy=score,
                    commit_hash=commit_hash,
                    commit_author=commit_author,
                    commit_date=commit_date,
                )

                if not self.allowlist.is_ignored(finding, raw_secret=token):
                    findings.append(finding)
                    flagged_raw_secrets.add(token)

        return findings
