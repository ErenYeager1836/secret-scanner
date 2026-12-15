"""
Running git and reading its patch output in a way that user configuration cannot break.

The history and pre-commit scanners read ``git log -p`` / ``git diff --cached`` output and
look for added lines. Several ordinary git settings change that output: ``color.ui=always``
wraps every header in ANSI escapes, ``diff.mnemonicPrefix`` turns ``b/`` into ``i/`` or
``w/``, ``diff.noprefix`` drops the prefix, ``diff.external`` and textconv drivers replace
the patch entirely, and ``core.quotepath`` C-quotes any path with non-ASCII bytes. Each of
those used to make the scanner see no files and report a clean result. Everything here pins
those settings on the command line, so a repository's config or the user's ``~/.gitconfig``
can no longer hide a secret.
"""

from __future__ import annotations

from dataclasses import dataclass
import re
import subprocess  # nosec B404
from typing import Iterable, Iterator, List, Optional

# Settings forced for every git call, overriding repository and global config.
GIT_BASE: List[str] = [
    "git",
    "-c", "core.quotepath=false",
    "-c", "color.ui=never",
    "-c", "color.diff=never",
    "-c", "diff.mnemonicPrefix=false",
    "-c", "diff.noprefix=false",
    "-c", "log.showSignature=false",
]

# Patch-shape flags shared by `git log -p` and `git diff`.
PATCH_FLAGS: List[str] = [
    "--no-color",
    "--no-ext-diff",
    "--no-textconv",
    "--src-prefix=a/",
    "--dst-prefix=b/",
    "--unified=0",
]

# Commit headers are written with a record separator that cannot start a patch line.
COMMIT_MARK = "\x1e"
LOG_FORMAT = "--format=" + COMMIT_MARK + "%H\x1f%an <%ae>\x1f%ad"

_HUNK_RE = re.compile(r"^@@ -[0-9,]+ \+([0-9]+)")

_ESCAPES = {
    "a": 0x07, "b": 0x08, "t": 0x09, "n": 0x0A, "v": 0x0B, "f": 0x0C, "r": 0x0D,
    '"': 0x22, "\\": 0x5C,
}


def unquote_path(raw: str) -> str:
    """Undoes git's C-style path quoting (``"dir/caf\\303\\251.txt"``)."""
    if len(raw) < 2 or not (raw.startswith('"') and raw.endswith('"')):
        return raw
    body = raw[1:-1]
    out = bytearray()
    i = 0
    while i < len(body):
        ch = body[i]
        if ch != "\\" or i + 1 == len(body):
            out.extend(ch.encode("utf-8"))
            i += 1
            continue
        nxt = body[i + 1]
        octal = body[i + 1:i + 4]
        if len(octal) == 3 and all(c in "01234567" for c in octal):
            out.append(int(octal, 8) & 0xFF)
            i += 4
        elif nxt in _ESCAPES:
            out.append(_ESCAPES[nxt])
            i += 2
        else:
            out.extend(ch.encode("utf-8"))
            i += 1
    return out.decode("utf-8", errors="replace")


def _target_path(header: str) -> Optional[str]:
    """Returns the new-side path of a ``+++ `` header, or None for a deletion."""
    raw = header[4:]
    if raw.startswith('"'):
        path = unquote_path(raw.rstrip("\t"))
    else:
        # git appends a TAB to the header when the name contains a space.
        path = raw[:-1] if raw.endswith("\t") else raw
    if path == "/dev/null":
        return None
    if path.startswith("b/"):
        return path[2:]
    return path


@dataclass
class AddedLine:
    """One line added by a commit or by the staged change."""

    file_path: str
    line_number: int
    text: str
    commit_hash: Optional[str] = None
    commit_author: Optional[str] = None
    commit_date: Optional[str] = None


def iter_added_lines(lines: Iterable[str]) -> Iterator[AddedLine]:
    """Walks patch output and yields every added line with its file and line number."""
    commit: Optional[str] = None
    author: Optional[str] = None
    date: Optional[str] = None
    current_file: Optional[str] = None
    line_num = 1
    in_header = True  # between `diff --git` and the first hunk of a file

    for line in lines:
        line = line.rstrip("\n")
        if line.startswith(COMMIT_MARK):
            fields = line[1:].split("\x1f")
            commit = fields[0][:8] if fields and fields[0] else None
            author = fields[1] if len(fields) > 1 else None
            date = fields[2] if len(fields) > 2 else None
            current_file = None
            in_header = True
            continue
        if line.startswith("diff --git "):
            current_file = None
            in_header = True
            continue
        if in_header and line.startswith("+++ "):
            current_file = _target_path(line)
            continue
        m = _HUNK_RE.match(line)
        if m:
            line_num = int(m.group(1))
            in_header = False
            continue
        if in_header:
            continue
        if line.startswith("+"):
            if current_file is not None:
                yield AddedLine(current_file, line_num, line[1:], commit, author, date)
            line_num += 1


def run_git_lines(args: List[str], cwd: str) -> Iterator[str]:
    """Streams a git command's stdout line by line instead of buffering it whole.

    ``git log -p --all`` on a large repository is gigabytes; reading it into memory at once
    is what the earlier implementation did.
    """
    proc = subprocess.Popen(  # nosec B603 B607
        GIT_BASE + args,
        cwd=cwd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    assert proc.stdout is not None  # nosec B101
    try:
        yield from proc.stdout
    finally:
        proc.stdout.close()
        stderr = proc.stderr.read() if proc.stderr else ""
        if proc.stderr:
            proc.stderr.close()
        code = proc.wait()
    if code != 0:
        raise subprocess.CalledProcessError(code, args, stderr=stderr)
