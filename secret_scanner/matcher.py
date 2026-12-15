"""
Detection engine matching lines against regex rules and Shannon entropy heuristics.
"""

from __future__ import annotations

from typing import Dict, List, Optional, Set

from secret_scanner.allowlist import Allowlist
from secret_scanner.entropy import (
    extract_high_entropy_tokens,
    is_placeholder_token,
    mask_line_content,
    mask_secret,
    shannon_entropy,
)
from secret_scanner.models import Finding
from secret_scanner.orks import is_valid_orks_key
from secret_scanner.rules import RuleEngine


SEVERITY_WEIGHT = {
    "CRITICAL": 4,
    "HIGH": 3,
    "MEDIUM": 2,
    "LOW": 1,
}


class _MatchCandidate:
    """Internal candidate holding a detected match before line-level deduplication."""

    def __init__(
        self,
        finding: Finding,
        raw_secret: str,
        match_start: int,
        match_end: int,
        sec_start: int,
        sec_end: int,
        severity_weight: int,
        order: int,
    ) -> None:
        self.finding = finding
        self.raw_secret = raw_secret
        self.match_start = match_start
        self.match_end = match_end
        self.sec_start = sec_start
        self.sec_end = sec_end
        self.severity_weight = severity_weight
        self.order = order

    def conflicts_with(self, other: _MatchCandidate) -> bool:
        """Checks if two candidates match the same or overlapping text on the line."""
        if self.raw_secret == other.raw_secret:
            return True
        if max(self.sec_start, other.sec_start) < min(self.sec_end, other.sec_end):
            return True
        if max(self.match_start, other.match_start) < min(self.match_end, other.match_end):
            return True
        return False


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
        # Checksum-valid ORKS keys seen during the scan, raw key -> first finding.
        # Kept in memory only (never serialized) so --revoke-orks can act on them.
        self.orks_keys: Dict[str, Finding] = {}

    ORKS_RULE_ID = "orks-key"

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
        candidates: List[_MatchCandidate] = []
        rule_order = 0

        # 1. Regex Rule Matching (collect candidate matches)
        for rule, regex in self.rule_engine.get_compiled():
            rule_order += 1
            for match in regex.finditer(line):
                try:
                    raw_secret = match.group(rule.secret_group)
                    sec_start = match.start(rule.secret_group)
                    sec_end = match.end(rule.secret_group)
                except IndexError:
                    raw_secret = match.group(0)
                    sec_start = match.start(0)
                    sec_end = match.end(0)

                if not raw_secret:
                    continue

                # ORKS keys carry a CRC-32 check: confirm it so near-misses are not reported.
                if rule.id == self.ORKS_RULE_ID and not is_valid_orks_key(raw_secret):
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

                if self.allowlist.is_ignored(finding, raw_secret=raw_secret):
                    continue

                candidates.append(
                    _MatchCandidate(
                        finding=finding,
                        raw_secret=raw_secret,
                        match_start=match.start(0),
                        match_end=match.end(0),
                        sec_start=sec_start,
                        sec_end=sec_end,
                        severity_weight=SEVERITY_WEIGHT.get(rule.severity.upper(), 0),
                        order=rule_order,
                    )
                )

        # Deduplicate overlapping matches: keep only highest-severity finding
        candidates.sort(
            key=lambda c: (c.severity_weight, len(c.raw_secret), -c.order),
            reverse=True,
        )

        selected: List[_MatchCandidate] = []
        for cand in candidates:
            if any(cand.conflicts_with(prev) for prev in selected):
                continue
            selected.append(cand)

        # Restore original character appearance order on the line
        selected.sort(key=lambda c: c.sec_start)

        findings: List[Finding] = [c.finding for c in selected]
        for c in selected:
            if c.finding.rule_id == self.ORKS_RULE_ID:
                self.orks_keys.setdefault(c.raw_secret, c.finding)
        flagged_raw_secrets: Set[str] = {c.raw_secret for c in selected}

        # 2. Standalone Shannon Entropy Analysis (if enabled)
        if self.enable_entropy:
            high_entropy_candidates = extract_high_entropy_tokens(
                line, threshold=self.entropy_threshold
            )
            for token, score in high_entropy_candidates:
                # Skip if already captured by or overlapping with an accepted regex rule
                if any(token in s or s in token for s in flagged_raw_secrets):
                    continue

                # Skip explicit dummy/placeholder values
                if is_placeholder_token(token):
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

        # Each snippet was masked for its own secret only. When a line holds several
        # secrets, re-mask every snippet with all of them so no report leaks a value.
        if len(flagged_raw_secrets) > 1:
            masked_line = mask_line_content(line, flagged_raw_secrets)
            for finding in findings:
                finding.line_content = masked_line

        return findings
