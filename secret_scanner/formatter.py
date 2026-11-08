"""
Output formatters for console presentation and machine-readable JSON reports.
"""

from __future__ import annotations

import json
import os
import sys
from typing import TextIO

from secret_scanner.models import Finding, ScanSummary


# ANSI escape sequences for terminal output
_USE_COLOR = sys.stdout.isatty() and "NO_COLOR" not in os.environ


def _color(text: str, code: str) -> str:
    if not _USE_COLOR:
        return text
    return f"\033[{code}m{text}\033[0m"


def red(text: str) -> str:
    return _color(text, "1;31")


def yellow(text: str) -> str:
    return _color(text, "1;33")


def cyan(text: str) -> str:
    return _color(text, "1;36")


def green(text: str) -> str:
    return _color(text, "1;32")


def bold(text: str) -> str:
    return _color(text, "1")


def dim(text: str) -> str:
    return _color(text, "2")


def _safe_write(stream: TextIO, text: str) -> None:
    try:
        stream.write(text)
    except UnicodeEncodeError:
        enc = getattr(stream, "encoding", None) or "utf-8"
        safe = text.encode(enc, errors="replace").decode(enc)
        stream.write(safe)


class ConsoleFormatter:
    """Renders human-friendly findings and audit summaries to the terminal."""

    @staticmethod
    def format_finding(f: Finding) -> str:
        sev = f.severity.upper()
        if sev == "CRITICAL":
            badge = red("[CRITICAL]")
        elif sev == "HIGH":
            badge = red("[HIGH]")
        elif sev == "MEDIUM":
            badge = yellow("[MEDIUM]")
        else:
            badge = cyan("[LOW]")

        lines = [
            f"{badge} {bold(f.rule_name)} {dim(f'({f.rule_id})')}",
            f"  {bold('Location:')} {cyan(f.file_path)}:{f.line_number}",
        ]

        if f.commit_hash:
            commit_meta = f"{cyan(f.commit_hash)}"
            if f.commit_author:
                commit_meta += f" by {f.commit_author}"
            if f.commit_date:
                commit_meta += f" on {f.commit_date}"
            lines.append(f"  {bold('Commit:')}   {commit_meta}")

        if f.entropy is not None:
            lines.append(f"  {bold('Entropy:')}  {f.entropy:.2f}")

        lines.append(f"  {bold('Masked:')}   {yellow(f.masked_secret)}")
        lines.append(f"  {bold('Snippet:')}  {dim(f.line_content)}")
        return "\n".join(lines)

    @classmethod
    def render(cls, summary: ScanSummary, stream: TextIO = sys.stdout) -> None:
        _safe_write(stream, bold("\n--- secret-scanner audit report ---\n\n"))
        _safe_write(stream, f"Target:    {summary.target}\n")
        _safe_write(stream, f"Mode:      {summary.scan_mode}\n")
        if summary.files_scanned > 0:
            _safe_write(stream, f"Files:     {summary.files_scanned}\n")
        if summary.commits_scanned > 0:
            _safe_write(stream, f"Commits:   {summary.commits_scanned}\n")
        _safe_write(stream, f"Duration:  {summary.duration_seconds:.2f}s\n\n")

        if not summary.findings:
            _safe_write(stream, green("[PASSED] No secrets or high-entropy tokens detected.\n\n"))
            return

        _safe_write(stream, red(f"[ALERT] {summary.total_findings} potential secret(s) detected!\n\n"))
        for idx, finding in enumerate(summary.findings, start=1):
            _safe_write(stream, f"#{idx} {cls.format_finding(finding)}\n\n")

        _safe_write(stream, bold("Summary Breakdown:\n"))
        _safe_write(stream, f"  Critical: {red(str(summary.critical_count))}\n")
        _safe_write(stream, f"  High:     {red(str(summary.high_count))}\n")
        _safe_write(stream, f"  Medium:   {yellow(str(summary.medium_count))}\n")
        _safe_write(stream, f"  Low:      {cyan(str(summary.low_count))}\n")
        _safe_write(stream, red("\nAction required: Revoke leaked credentials and scrub repository history.\n\n"))


class JsonFormatter:
    """Renders findings and audit metadata as a structured JSON document."""

    @staticmethod
    def render(summary: ScanSummary, stream: TextIO = sys.stdout) -> None:
        data = summary.to_dict()
        _safe_write(stream, json.dumps(data, indent=2) + "\n")


SARIF_LEVEL_MAP = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
}


class SarifFormatter:
    """Renders scan findings in OASIS SARIF v2.1.0 format for GitHub Code Scanning."""

    @staticmethod
    def to_sarif_dict(summary: ScanSummary) -> dict:
        rule_map = {}
        results = []

        for f in summary.findings:
            sarif_level = SARIF_LEVEL_MAP.get(f.severity.upper(), "warning")
            if f.rule_id not in rule_map:
                rule_map[f.rule_id] = {
                    "id": f.rule_id,
                    "name": f.rule_name.replace(" ", ""),
                    "shortDescription": {"text": f.rule_name},
                    "defaultConfiguration": {"level": sarif_level},
                }

            result_item = {
                "ruleId": f.rule_id,
                "level": sarif_level,
                "message": {
                    "text": f"Potential {f.rule_name} detected ({f.masked_secret}).",
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {
                                "uri": f.file_path,
                                "uriBaseId": "%SRCROOT%",
                            },
                            "region": {
                                "startLine": max(1, f.line_number),
                                "snippet": {
                                    "text": f.line_content,
                                },
                            },
                        }
                    }
                ],
                "properties": {
                    "maskedSecret": f.masked_secret,
                    "entropy": round(f.entropy, 2) if f.entropy is not None else None,
                    "fingerprint": f.fingerprint,
                },
            }
            if f.commit_hash:
                result_item["properties"]["commitHash"] = f.commit_hash
            results.append(result_item)

        sarif_doc = {
            "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": summary.scanner,
                            "version": summary.version,
                            "informationUri": "https://github.com/ErenYeager1836/secret-scanner",
                            "rules": list(rule_map.values()),
                        }
                    },
                    "results": results,
                }
            ],
        }
        return sarif_doc

    @classmethod
    def render(cls, summary: ScanSummary, stream: TextIO = sys.stdout) -> None:
        data = cls.to_sarif_dict(summary)
        _safe_write(stream, json.dumps(data, indent=2) + "\n")
