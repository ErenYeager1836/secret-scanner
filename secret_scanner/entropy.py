"""
Shannon entropy calculation, candidate token extraction, and secret masking utilities.
"""

from __future__ import annotations

import collections
import math
import re
from typing import Iterable, List, Tuple, Union


def shannon_entropy(data: str) -> float:
    """
    Calculates the Shannon entropy of a string:
    H(X) = - sum(P(x) * log2(P(x)))

    High entropy indicates high randomness (e.g., cryptographic keys, hashes,
    base64/hex secrets). Low entropy indicates structured natural language or
    repetitive patterns.
    """
    if not data:
        return 0.0

    length = len(data)
    frequencies = collections.Counter(data)
    entropy = 0.0

    for count in frequencies.values():
        probability = count / length
        entropy -= probability * math.log2(probability)

    return entropy


def mask_secret(secret: str) -> str:
    """
    Safely masks a secret string so it can be rendered in logs, console, or JSON reports.
    Never outputs unmasked plaintext credentials.
    - Secrets under 12 characters: 100% masked (zero visible characters).
    - Secrets 12 to 24 characters: 2 prefix + '*' + 2 suffix.
    - Secrets > 24 characters: 3 prefix + '*' + 3 suffix.
    """
    if not secret:
        return "********"

    n = len(secret)
    if n < 12:
        return "*" * n
    if n <= 24:
        visible_prefix = 2
        visible_suffix = 2
        masked_len = n - (visible_prefix + visible_suffix)
        return secret[:visible_prefix] + ("*" * masked_len) + secret[-visible_suffix:]

    # For secrets > 24 characters: show 3 prefix and 3 suffix
    visible_prefix = 3
    visible_suffix = 3
    masked_len = n - (visible_prefix + visible_suffix)
    return secret[:visible_prefix] + ("*" * masked_len) + secret[-visible_suffix:]


def mask_line_content(line: str, secrets: Union[str, Iterable[str]]) -> str:
    """
    Replaces every plaintext secret in a line with its masked counterpart.

    Pass every secret detected on the line, not only the one a finding is about:
    a line such as ``AWS=<key> GH=<token>`` yields two findings, and each finding's
    snippet must hide both values. Longer secrets are masked first so a secret that
    contains another one is not left half-masked.
    Truncates overly long lines to prevent bloated reports.
    """
    if isinstance(secrets, str):
        secrets = [secrets]
    sanitized = line.lstrip("\ufeff")
    for secret in sorted({s for s in secrets if s}, key=len, reverse=True):
        sanitized = sanitized.replace(secret, mask_secret(secret))
    sanitized = sanitized.strip()
    if len(sanitized) > 160:
        sanitized = sanitized[:157] + "..."
    return sanitized


# Candidate token regex: matches contiguous alphanumeric / base64 / hex strings (16+ chars)
_TOKEN_PATTERN = re.compile(r"[A-Za-z0-9+/=_\-]{16,}")

# Filter regexes for common false positives
_UUID_PATTERN = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)

COMMON_FILE_EXTENSIONS = (
    ".sh", ".py", ".js", ".ts", ".jsx", ".tsx", ".json", ".yaml", ".yml",
    ".md", ".txt", ".html", ".css", ".conf", ".cfg", ".xml", ".toml",
)

EXACT_PLACEHOLDERS = {
    "example", "placeholder", "fake", "dummy", "changeme",
    "your_key", "your_token", "sample", "test_key", "test_token", "my_secret",
}

_PLACEHOLDER_PREFIX_PATTERN = re.compile(
    r"^(?:your[_-]?(?:api[_-]?)?key(?:[_-]?here)?|placeholder[_-]|dummy[_-]|sample[_-]|fake[_-]|test[_-](?:key|token))",
    re.IGNORECASE,
)


def is_placeholder_token(token: str) -> bool:
    """Evaluates whether an extracted token is an explicit placeholder or dummy value.

    Uses anchored prefix, repetition, and exact token matching rather than naive
    substring checks, ensuring that real high-entropy secrets whose random characters
    coincidentally contain placeholder fragments (e.g. 'dummy', 'fake') are NOT suppressed.
    """
    lower = token.lower()

    # 1. Exact matches to known placeholder tokens
    if lower in EXACT_PLACEHOLDERS:
        return True

    # 2. Repeated placeholder phrases (e.g. CHANGEME_CHANGEME_CHANGEME_123)
    if "changeme_changeme" in lower or "placeholder_placeholder" in lower:
        return True

    # 3. Explicit placeholder prefix patterns
    if _PLACEHOLDER_PREFIX_PATTERN.match(lower):
        return True

    return False


def extract_high_entropy_tokens(
    text: str,
    threshold: float = 4.3,
    min_length: int = 20,
) -> List[Tuple[str, float]]:
    """
    Scans a line of text for candidate tokens that exceed the Shannon entropy threshold.
    Returns a list of tuples: (token, entropy_score).
    """
    findings: List[Tuple[str, float]] = []

    for match in _TOKEN_PATTERN.finditer(text):
        raw_match = match.group(0)

        # Handle mid-token assignment operators (e.g. key=VALUE) by evaluating sub-segments
        candidate_tokens: List[str] = []
        if raw_match.rstrip("=").find("=") != -1:
            candidate_tokens.extend([part for part in raw_match.split("=") if len(part) >= min_length])
        else:
            if len(raw_match) >= min_length:
                candidate_tokens.append(raw_match)

        start_idx = match.start()
        prefix = text[max(0, start_idx - 12):start_idx]

        for token in candidate_tokens:
            # Skip standard UUID strings
            if _UUID_PATTERN.match(token):
                continue

            # Skip strings that are entirely a single repeated character or low diversity
            if len(set(token)) <= 3:
                continue

            # Skip pure numerical sequences or date-like stamps
            if token.isdigit():
                continue

            # Skip tokens that are part of a URL, shell variable, or filesystem path
            if "://" in prefix or prefix.endswith(".") or prefix.endswith("/") or prefix.endswith("$"):
                continue

            lower_token = token.lower()
            if (
                lower_token.startswith("http")
                or lower_token.startswith("www.")
                or "github.com" in lower_token
            ):
                continue

            # Skip filesystem paths with directory separators and code file extensions
            if "/" in token and (
                any(lower_token.endswith(ext) for ext in COMMON_FILE_EXTENSIONS)
                or "/." in token
                or "../" in token
            ):
                continue

            # Skip explicit dummy/placeholder tokens
            if is_placeholder_token(token):
                continue

            score = shannon_entropy(token)
            if score >= threshold:
                findings.append((token, score))

    return findings
