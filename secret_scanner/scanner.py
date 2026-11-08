"""
Scanning engines for filesystem directories, git commit history, and pre-commit staged diffs.
"""

from __future__ import annotations

import os
from pathlib import Path
import re
import subprocess  # nosec B404
import time
from typing import List, Optional, Set

from secret_scanner.matcher import ContentMatcher
from secret_scanner.models import Finding, ScanSummary


# Default ignored directories when scanning filesystem
IGNORED_DIR_NAMES: Set[str] = {
    ".git",
    ".venv",
    "venv",
    "node_modules",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".tox",
    "dist",
    "build",
    "eggs",
    ".eggs",
}

# Default ignored file extensions (binary / media / archives / web bundles)
IGNORED_EXTENSIONS: Set[str] = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".svg",
    ".pdf", ".zip", ".tar", ".gz", ".7z", ".rar",
    ".pyc", ".pyo", ".pyd", ".so", ".dll", ".dylib", ".exe",
    ".woff", ".woff2", ".ttf", ".eot",
    ".db", ".sqlite", ".sqlite3",
    ".map",
}

# Noisy dependency lockfiles containing high-entropy SHA/integrity hashes
IGNORED_FILE_NAMES: Set[str] = {
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "poetry.lock",
    "cargo.lock",
    "composer.lock",
    "gemfile.lock",
}

MAX_FILE_SIZE_BYTES = 2 * 1024 * 1024  # 2 MB


def should_skip_file(file_path: Path | str) -> bool:
    """Evaluates if a file should be skipped due to extension, lockfile, or minification."""
    p = Path(file_path)
    name_lower = p.name.lower()
    if name_lower in IGNORED_FILE_NAMES:
        return True
    if name_lower.endswith(".min.js") or name_lower.endswith(".min.css") or name_lower.endswith(".bundle.js"):
        return True
    if p.suffix.lower() in IGNORED_EXTENSIONS:
        return True
    return False


def is_binary_file(file_path: Path) -> bool:
    """Checks if a file appears to be binary by testing for null bytes in initial chunk."""
    try:
        with file_path.open("rb") as f:
            chunk = f.read(1024)
            return b"\x00" in chunk
    except OSError:
        return True


class DirectoryScanner:
    """Scans files in a local directory tree for secret leaks."""

    def __init__(self, matcher: ContentMatcher) -> None:
        self.matcher = matcher

    def scan(self, target_path: str | Path) -> ScanSummary:
        start_time = time.time()
        base_dir = Path(target_path).resolve()
        findings: List[Finding] = []
        files_count = 0

        if not base_dir.exists():
            raise FileNotFoundError(f"Target path does not exist: {target_path}")

        # Single file target handling
        if base_dir.is_file():
            if not is_binary_file(base_dir):
                findings.extend(self._scan_file(base_dir, base_dir.parent))
                files_count = 1
            return ScanSummary(
                target=str(target_path),
                scan_mode="directory",
                files_scanned=files_count,
                duration_seconds=time.time() - start_time,
                findings=findings,
            )

        # Directory traversal
        for root, dirs, files in os.walk(base_dir):
            # Prune ignored directory subtrees in-place
            dirs[:] = [d for d in dirs if d not in IGNORED_DIR_NAMES and not d.endswith(".egg-info")]

            for file_name in files:
                p = Path(root) / file_name
                rel_path = p.relative_to(base_dir).as_posix()

                # Filter by extension, lockfile, or allowlist
                if should_skip_file(p):
                    continue
                if self.matcher.allowlist.is_path_ignored(rel_path):
                    continue

                try:
                    stat = p.stat()
                    if stat.st_size > MAX_FILE_SIZE_BYTES:
                        continue
                except OSError:
                    continue

                if is_binary_file(p):
                    continue

                files_count += 1
                file_findings = self._scan_file(p, base_dir)
                findings.extend(file_findings)

        return ScanSummary(
            target=str(target_path),
            scan_mode="directory",
            files_scanned=files_count,
            duration_seconds=time.time() - start_time,
            findings=findings,
        )

    def _scan_file(self, file_path: Path, base_dir: Path) -> List[Finding]:
        findings: List[Finding] = []
        rel_path = file_path.relative_to(base_dir).as_posix() if base_dir in file_path.parents else file_path.name

        try:
            with file_path.open("r", encoding="utf-8", errors="replace") as f:
                for line_idx, line in enumerate(f, start=1):
                    line_findings = self.matcher.scan_line(
                        line=line,
                        line_number=line_idx,
                        file_path=rel_path,
                    )
                    findings.extend(line_findings)
        except OSError:
            pass

        return findings


class GitHistoryScanner:
    """Scans all historical git commits in a repository to catch leaked secrets."""

    def __init__(self, matcher: ContentMatcher) -> None:
        self.matcher = matcher

    def is_git_repo(self, path: Path) -> bool:
        """Verifies if path belongs to a git work tree."""
        try:
            res = subprocess.run(  # nosec B603 B607
                ["git", "rev-parse", "--is-inside-work-tree"],
                cwd=str(path),
                capture_output=True,
                text=True,
                check=False,
            )
            return res.returncode == 0 and "true" in res.stdout
        except (subprocess.SubprocessError, FileNotFoundError):
            return False

    def scan(self, target_path: str | Path, max_commits: Optional[int] = None) -> ScanSummary:
        start_time = time.time()
        repo_path = Path(target_path).resolve()
        if repo_path.is_file():
            repo_path = repo_path.parent

        if not self.is_git_repo(repo_path):
            raise ValueError(f"Directory is not a git repository: {target_path}")

        # Construct git log command
        cmd = ["git", "log", "-p", "--full-history", "--all", "--unified=0"]
        if max_commits and max_commits > 0:
            cmd.extend(["-n", str(max_commits)])

        try:
            res = subprocess.run(  # nosec B603 B607
                cmd,
                cwd=str(repo_path),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                check=True,
            )
        except subprocess.CalledProcessError as err:
            raise RuntimeError(f"Git log failed: {err.stderr}") from err

        findings, commits_count = self._parse_git_diff(res.stdout)

        return ScanSummary(
            target=str(target_path),
            scan_mode="git-history",
            files_scanned=0,
            commits_scanned=commits_count,
            duration_seconds=time.time() - start_time,
            findings=findings,
        )

    def _parse_git_diff(self, diff_text: str) -> tuple[List[Finding], int]:
        findings: List[Finding] = []
        commits_seen: Set[str] = set()

        current_commit: Optional[str] = None
        current_author: Optional[str] = None
        current_date: Optional[str] = None
        current_file: Optional[str] = None
        current_line_num: int = 1

        commit_re = re.compile(r"^commit\s+([a-f0-9]{7,40})")
        author_re = re.compile(r"^Author:\s+(.+)")
        date_re = re.compile(r"^Date:\s+(.+)")
        diff_file_re = re.compile(r"^\+\+\+\s+b/(.+)")
        hunk_re = re.compile(r"^@@\s+-[0-9,]+\s+\+([0-9]+)")

        for line in diff_text.splitlines():
            # Check commit header
            m_commit = commit_re.match(line)
            if m_commit:
                current_commit = m_commit.group(1)[:8]
                commits_seen.add(current_commit)
                continue

            m_author = author_re.match(line)
            if m_author:
                current_author = m_author.group(1).strip()
                continue

            m_date = date_re.match(line)
            if m_date:
                current_date = m_date.group(1).strip()
                continue

            m_file = diff_file_re.match(line)
            if m_file:
                current_file = m_file.group(1).strip()
                continue

            m_hunk = hunk_re.match(line)
            if m_hunk:
                current_line_num = int(m_hunk.group(1))
                continue

            # Detect added lines in diff (starts with '+', but not '+++')
            if line.startswith("+") and not line.startswith("+++"):
                added_line = line[1:]
                if current_file:
                    if not should_skip_file(current_file) and not self.matcher.allowlist.is_path_ignored(current_file):
                        line_findings = self.matcher.scan_line(
                            line=added_line,
                            line_number=current_line_num,
                            file_path=current_file,
                            commit_hash=current_commit,
                            commit_author=current_author,
                            commit_date=current_date,
                        )
                        findings.extend(line_findings)
                current_line_num += 1

        return findings, len(commits_seen)


class PreCommitScanner:
    """Scans staged git changes (git index) to prevent committing secrets."""

    def __init__(self, matcher: ContentMatcher) -> None:
        self.matcher = matcher

    def scan(self, target_path: str | Path = ".") -> ScanSummary:
        start_time = time.time()
        repo_path = Path(target_path).resolve()
        if repo_path.is_file():
            repo_path = repo_path.parent

        # Get staged diff: git diff --cached --unified=0
        try:
            res = subprocess.run(  # nosec B603 B607
                ["git", "diff", "--cached", "--unified=0"],
                cwd=str(repo_path),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                check=True,
            )
        except subprocess.CalledProcessError as err:
            raise RuntimeError(f"Failed to inspect staged git changes: {err.stderr}") from err
        except FileNotFoundError as err:
            raise RuntimeError(f"Git binary not found: {err}") from err

        findings: List[Finding] = []
        current_file: Optional[str] = None
        current_line_num: int = 1

        diff_file_re = re.compile(r"^\+\+\+\s+b/(.+)")
        hunk_re = re.compile(r"^@@\s+-[0-9,]*\s+\+([0-9]+)")

        for line in res.stdout.splitlines():
            m_file = diff_file_re.match(line)
            if m_file:
                current_file = m_file.group(1).strip()
                continue

            m_hunk = hunk_re.match(line)
            if m_hunk:
                current_line_num = int(m_hunk.group(1))
                continue

            if line.startswith("+") and not line.startswith("+++"):
                added_line = line[1:]
                if current_file:
                    if not should_skip_file(current_file) and not self.matcher.allowlist.is_path_ignored(current_file):
                        line_findings = self.matcher.scan_line(
                            line=added_line,
                            line_number=current_line_num,
                            file_path=current_file,
                        )
                        findings.extend(line_findings)
                current_line_num += 1

        return ScanSummary(
            target=str(target_path),
            scan_mode="pre-commit",
            files_scanned=0,
            commits_scanned=0,
            duration_seconds=time.time() - start_time,
            findings=findings,
        )
