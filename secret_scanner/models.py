"""
Data models and structure definitions for secret-scanner.
"""

from __future__ import annotations

from secret_scanner import __version__
from dataclasses import dataclass, field
import hashlib
from typing import Any, Dict, List, Optional


@dataclass
class Rule:
    """Detection rule defined via regular expression and optional entropy gates."""
    id: str
    name: str
    description: str
    pattern: str
    severity: str = "HIGH"
    entropy_threshold: Optional[float] = None
    secret_group: int = 0
    tags: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "description": self.description,
            "pattern": self.pattern,
            "severity": self.severity,
            "entropy_threshold": self.entropy_threshold,
            "secret_group": self.secret_group,
            "tags": self.tags,
        }


@dataclass
class Finding:
    """Represents an identified sensitive credential or high-entropy token."""
    rule_id: str
    rule_name: str
    severity: str
    file_path: str
    line_number: int
    masked_secret: str
    line_content: str
    entropy: Optional[float] = None
    commit_hash: Optional[str] = None
    commit_author: Optional[str] = None
    commit_date: Optional[str] = None
    fingerprint: str = ""

    def __post_init__(self) -> None:
        if not self.fingerprint:
            raw_id = f"{self.rule_id}:{self.file_path}:{self.line_number}:{self.commit_hash or ''}"
            self.fingerprint = hashlib.sha256(raw_id.encode("utf-8")).hexdigest()[:16]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "rule_name": self.rule_name,
            "severity": self.severity,
            "file_path": self.file_path,
            "line_number": self.line_number,
            "commit_hash": self.commit_hash,
            "commit_author": self.commit_author,
            "commit_date": self.commit_date,
            "masked_secret": self.masked_secret,
            "entropy": round(self.entropy, 2) if self.entropy is not None else None,
            "line_content": self.line_content,
            "fingerprint": self.fingerprint,
        }


@dataclass
class ScanSummary:
    """Summary of a scan operation over a directory or git history."""
    scanner: str = "secret-scanner"
    version: str = __version__
    target: str = "."
    scan_mode: str = "directory"
    files_scanned: int = 0
    commits_scanned: int = 0
    duration_seconds: float = 0.0
    findings: List[Finding] = field(default_factory=list)

    @property
    def total_findings(self) -> int:
        return len(self.findings)

    @property
    def critical_count(self) -> int:
        return sum(1 for f in self.findings if f.severity.upper() == "CRITICAL")

    @property
    def high_count(self) -> int:
        return sum(1 for f in self.findings if f.severity.upper() == "HIGH")

    @property
    def medium_count(self) -> int:
        return sum(1 for f in self.findings if f.severity.upper() == "MEDIUM")

    @property
    def low_count(self) -> int:
        return sum(1 for f in self.findings if f.severity.upper() == "LOW")

    def to_dict(self) -> Dict[str, Any]:
        return {
            "scanner": self.scanner,
            "version": self.version,
            "target": self.target,
            "scan_mode": self.scan_mode,
            "files_scanned": self.files_scanned,
            "commits_scanned": self.commits_scanned,
            "duration_seconds": round(self.duration_seconds, 3),
            "total_findings": self.total_findings,
            "severity_counts": {
                "critical": self.critical_count,
                "high": self.high_count,
                "medium": self.medium_count,
                "low": self.low_count,
            },
            "findings": [f.to_dict() for f in self.findings],
        }
