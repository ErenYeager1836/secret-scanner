"""
Command-line interface entry point for secret-scanner.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import List, Optional

from secret_scanner import __version__
from secret_scanner.allowlist import find_default_allowlist, load_allowlist_from_file
from secret_scanner.formatter import ConsoleFormatter, JsonFormatter, SarifFormatter
from secret_scanner.matcher import ContentMatcher
from secret_scanner.models import ScanSummary
from secret_scanner.rules import RuleEngine, load_default_rules, load_rules_from_file
from secret_scanner.scanner import DirectoryScanner, GitHistoryScanner, PreCommitScanner


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="secret-scanner",
        description=(
            "Lightweight, auditable secret scanner for local directories and git history "
            "with Shannon entropy analysis."
        ),
    )
    parser.add_argument(
        "path",
        nargs="?",
        default=".",
        help="Path to directory, file, or git repository to scan (default: current directory).",
    )
    parser.add_argument(
        "--git",
        action="store_true",
        help="Scan git commit history (all commits or bounded by --max-commits).",
    )
    parser.add_argument(
        "--max-commits",
        type=int,
        default=None,
        help="Limit number of recent commits scanned in git mode.",
    )
    parser.add_argument(
        "--pre-commit",
        action="store_true",
        help="Pre-commit hook mode: scans only staged git changes (git diff --cached).",
    )
    parser.add_argument(
        "--rules",
        type=str,
        default=None,
        help="Path to custom detection rules file (JSON or YAML).",
    )
    parser.add_argument(
        "--extend-rules",
        action="store_true",
        help="Combine custom rules with default rules instead of replacing them.",
    )
    parser.add_argument(
        "--allowlist",
        type=str,
        default=None,
        help="Path to allowlist file (.secretsignore, JSON, or YAML).",
    )
    parser.add_argument(
        "--entropy",
        dest="entropy",
        action="store_true",
        default=True,
        help="Enable Shannon entropy detection for high-entropy tokens (default: enabled).",
    )
    parser.add_argument(
        "--no-entropy",
        dest="entropy",
        action="store_false",
        help="Disable Shannon entropy detection.",
    )
    parser.add_argument(
        "--entropy-threshold",
        type=float,
        default=4.3,
        help="Shannon entropy threshold for flagging candidate tokens (default: 4.3).",
    )
    parser.add_argument(
        "--format",
        choices=["console", "json", "sarif"],
        default="console",
        help="Output format: console, json, or sarif (default: console).",
    )
    parser.add_argument(
        "-o",
        "--output",
        type=str,
        default=None,
        help="File path to write the scan report.",
    )
    parser.add_argument(
        "--revoke-orks",
        action="store_true",
        help=(
            "For each ORKS key found, ask its issuer to quarantine it (needs the orkskit "
            "package). Dry run unless --yes is also given."
        ),
    )
    parser.add_argument(
        "--yes",
        action="store_true",
        help="With --revoke-orks: really send the revocation requests.",
    )
    parser.add_argument(
        "--orks-contact",
        type=str,
        default=None,
        help="With --revoke-orks: reporter contact sent to issuers, e.g. mailto:you@example.org.",
    )
    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="Enable verbose output.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
        help="Show program version number and exit.",
    )
    return parser


def revoke_orks_keys(matcher: ContentMatcher, args: argparse.Namespace) -> int:
    """Report every ORKS key the scan found to its issuer. Returns the number that failed."""
    if not matcher.orks_keys:
        return 0
    try:
        from orkskit.reporter import Reporter
    except ImportError:
        sys.stderr.write(
            "--revoke-orks needs orkskit: pip install git+https://github.com/ErenYeager1836/orkskit\n"
        )
        return len(matcher.orks_keys)

    reporter = Reporter(reporter_contact=args.orks_contact)
    failed = 0
    mode = "revoking" if args.yes else "dry run"
    sys.stderr.write(f"ORKS: {len(matcher.orks_keys)} key(s) found, {mode}\n")
    for key, finding in matcher.orks_keys.items():
        outcome = reporter.revoke(
            key, dry_run=not args.yes, location=f"{finding.file_path}:{finding.line_number}"
        )
        line = f"  {outcome.action.value}: {outcome.key_redacted} ({outcome.location})"
        if outcome.mode_applied:
            line += f" mode={outcome.mode_applied}"
        if outcome.hard_revoke_at:
            line += f" hard_revoke_at={outcome.hard_revoke_at}"
        if outcome.detail:
            line += f" - {outcome.detail}"
        sys.stderr.write(line + "\n")
        if not outcome.ok:
            failed += 1
    return failed


def build_matcher(args: argparse.Namespace, target_path: Path) -> ContentMatcher:
    # 1. Load Rules
    if args.rules:
        custom_rules = load_rules_from_file(args.rules)
        if args.extend_rules:
            rules = load_default_rules() + custom_rules
        else:
            rules = custom_rules
    else:
        rules = load_default_rules()

    rule_engine = RuleEngine(rules=rules)

    # 2. Load Allowlist
    if args.allowlist:
        allowlist = load_allowlist_from_file(args.allowlist)
    else:
        allowlist = find_default_allowlist(target_path if target_path.is_dir() else target_path.parent)

    # 3. Initialize Matcher
    return ContentMatcher(
        rule_engine=rule_engine,
        allowlist=allowlist,
        enable_entropy=args.entropy,
        entropy_threshold=args.entropy_threshold,
    )


def run_scan(args: argparse.Namespace, matcher: Optional[ContentMatcher] = None) -> ScanSummary:
    target_path = Path(args.path)
    if matcher is None:
        matcher = build_matcher(args, target_path)

    # 4. Execute Scanner Mode
    if getattr(args, "pre_commit", False):
        scanner = PreCommitScanner(matcher=matcher)
        return scanner.scan(target_path=target_path)
    elif args.git:
        scanner = GitHistoryScanner(matcher=matcher)
        return scanner.scan(target_path=target_path, max_commits=args.max_commits)
    else:
        scanner = DirectoryScanner(matcher=matcher)
        return scanner.scan(target_path=target_path)


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        matcher = build_matcher(args, Path(args.path))
        summary = run_scan(args, matcher)
    except Exception as err:
        sys.stderr.write(f"Error: {err}\n")
        return 2

    # Render formatted output
    out_stream = sys.stdout
    file_handle = None
    if args.output:
        try:
            file_handle = open(args.output, "w", encoding="utf-8")
            out_stream = file_handle
        except OSError as err:
            sys.stderr.write(f"Error opening output file '{args.output}': {err}\n")
            return 2

    try:
        if args.format == "json":
            JsonFormatter.render(summary, stream=out_stream)
        elif args.format == "sarif":
            SarifFormatter.render(summary, stream=out_stream)
        else:
            ConsoleFormatter.render(summary, stream=out_stream)
    finally:
        if file_handle:
            file_handle.close()

    if args.revoke_orks:
        revoke_orks_keys(matcher, args)

    # Non-zero exit code when findings exist
    return 1 if summary.total_findings > 0 else 0


if __name__ == "__main__":
    sys.exit(main())
