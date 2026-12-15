# secret-scanner design notes

This document explains how a scan works, which inputs the scanner trusts, and the
failure modes that shaped the code. The README covers usage.

## Pipeline

```
 directory walk ─┐
 git log -p ─────┼─> added / file lines ─> ContentMatcher.scan_line ─> Finding ─> formatter
 git diff --cached┘                         │                                   (console,
                                            ├─ regex rules (+ per-rule entropy)   JSON, SARIF)
                                            ├─ overlap dedup by severity
                                            ├─ standalone Shannon-entropy tokens
                                            ├─ allowlist (paths, hashes, fingerprints, nosec)
                                            └─ snippet masking
```

Every source reduces to "a line of text, a path, a line number, and optionally a
commit". `ContentMatcher` never sees where the line came from, so the three modes share
one detection path and one set of tests.

## Reading git output

`secret_scanner/gitdiff.py` owns every git invocation. The history scanner runs
`git log -p --full-history --all` and the pre-commit scanner runs `git diff --cached`.
Both are parsed by one state machine, `iter_added_lines`.

### Configuration is hostile input

Patch output is shaped by repository and user configuration, and the scanner used to
trust it. Each setting below made a scan of a leaking repository report **PASSED**:

| Setting | Effect on the old parser |
| --- | --- |
| `color.ui=always`, `color.diff=always` | ANSI escapes before `commit`, `+++` and `@@`, so no header matched. |
| `diff.mnemonicPrefix=true` | Staged diffs use `i/` and `w/` instead of `b/`. |
| `diff.noprefix=true` | No prefix at all. |
| `diff.external`, textconv drivers | Patch replaced by the driver's output. |
| `core.quotepath` (default `true`) | Paths with non-ASCII bytes are written `"caf\303\251.py"`. |

The last one is the worst: it is git's default. A quoted header did not match, so the
parser kept the *previous* file as the current one. If that file was a skipped lockfile,
every secret in the quoted file was skipped with it.

The fix is to pin everything on the command line, where it overrides all config scopes:
`-c core.quotepath=false -c color.ui=never -c color.diff=never -c diff.mnemonicPrefix=false
-c diff.noprefix=false -c log.showSignature=false`, plus `--no-color --no-ext-diff
--no-textconv --src-prefix=a/ --dst-prefix=b/`. Paths that git still quotes (those holding
`"`, `\` or control characters) are decoded by `unquote_path`.

### Commit headers

Commit metadata is printed with `--format=\x1e%H\x1f%an <%ae>\x1f%ad`. A record separator
cannot start a patch line (patch lines start with `+`, `-`, space, `@`, `\` or a header
keyword), so commit boundaries are unambiguous and do not depend on `Author:` / `Date:`
text that `log.showSignature` or a custom `format.pretty` could change.

### Header state

The parser tracks whether it is between `diff --git` and the first `@@` of a file. Only
there is `+++ ` a header. Previously an added line whose content began with `++ b/` was
read as a file header and the real path was lost for the rest of the hunk.

### Streaming

`run_git_lines` reads git's stdout line by line through `Popen`. The old code used
`subprocess.run(capture_output=True)`, which buffers the whole history. On the 124-commit,
169 MB `claude-cookbooks` repository peak RSS dropped from 1.4 GB to 220 MB with identical
findings; what remains is the findings list itself.

## Detection

1. **Regex rules** (`rules/default_rules.yaml`). A rule may name a capture group holding
   the secret and a minimum entropy for it. ORKS keys also need a valid CRC-32.
2. **Overlap dedup.** Candidates that share text are reduced to the highest severity,
   then the longest secret, then the earliest rule.
3. **Entropy tokens.** Runs of `[A-Za-z0-9+/=_-]{20,}` above the threshold (default 4.3
   bits per character) that no rule already covers, after filtering UUIDs, low-diversity
   strings, numbers, URLs, paths and placeholders.
4. **Allowlist.** Path globs, per-rule paths, SHA-256 of the secret, finding fingerprints,
   line regexes and inline `nosec` / `secret-scanner:ignore` markers.

## Masking

A finding's snippet is the source line with secrets replaced by `mask_secret` output.
When one line holds several secrets, every finding's snippet masks all of them. Masking
runs longest-first so a secret that contains another is not half-masked. Before 0.1.3
each snippet masked only its own secret, so a JSON or SARIF report of
`AWS=<key> GH=<token>` printed the GitHub token in plain text inside the AWS finding.

Fingerprints are `sha256(rule:path:line:commit)[:16]` and do not depend on the snippet,
so the masking change does not invalidate existing allowlists.

## Known gaps

- Merge commits print no patch, so a secret added only while resolving a conflict is not
  scanned. `--diff-merges=remerge` (git 2.36+) would cover it.
- Directory scans follow file symlinks and read files under 2 MB only.
- Detection is per line; multi-line secrets other than PEM private key headers are not
  matched.
