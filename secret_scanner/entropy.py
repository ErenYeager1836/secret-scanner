"""
Shannon entropy calculation, candidate token extraction, and secret masking utilities.
"""

from __future__ import annotations

import collections
import math
import re
from typing import List, Tuple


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


def mask_line_content(line: str, secret: str) -> str:
    """
    Replaces instances of the plaintext secret in a line with its masked counterpart.
    Truncates overly long lines to prevent bloated reports.
    """
    cleaned = line.lstrip("\ufeff")
    masked = mask_secret(secret)
    sanitized = cleaned.replace(secret, masked).strip()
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

PLACEHOLDER_KEYWORDS = (
    "example", "placeholder", "fake", "dummy", "changeme", "your_key",
    "your_token", "sample", "test_key", "test_token", "my_secret",
)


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

            # Skip common dummy/placeholder tokens
            if any(kw in lower_token for kw in PLACEHOLDER_KEYWORDS):
                continue

            score = shannon_entropy(token)
            if score >= threshold:
                findings.append((token, score))

    return findings
