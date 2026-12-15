# Changelog

## 0.1.3 (unreleased)

### Fixed
- Report snippets now mask every secret on the line. A line with two secrets used to
  print the second one in plain text inside the first finding's snippet (console, JSON
  and SARIF).
- History and pre-commit scans no longer report a clean result when git configuration
  changes patch output: `color.ui=always`, `color.diff=always`, `diff.mnemonicPrefix`,
  `diff.noprefix`, `diff.external` / textconv drivers.
- Secrets in files whose names git C-quotes (non-ASCII, `"`, tab) are found in history
  scans. They used to be attributed to, and skipped with, the previous file.
- An added line beginning with `++ b/` is treated as content, not a file header.
- `version` in JSON and SARIF reports matches the installed package (it was stuck at
  0.1.1).

### Changed
- `git log -p` output is streamed instead of buffered: peak memory on a 169 MB
  repository fell from 1.4 GB to 220 MB.
