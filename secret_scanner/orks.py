"""
Offline validation of ORKS (Open Revocable Key Standard) keys.

ORKS keys name their issuer and end in a CRC-32 check, so a match can be
confirmed without any network call and false positives drop to about one in
four billion. See https://github.com/6d6b68/ORKS (Draft v0.2, sections 3, 11.6
and 11.14). Revocation itself lives in the optional ``orkskit`` package.
"""

from __future__ import annotations

import zlib

BASE62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
_SCHEME = "secret-token:"

# Example key published in the spec; never report or revoke it.
SPEC_TEST_VECTORS = frozenset(
    {"orks_api.example.com_4Zq9mLpX2vR7tK1sB8nW3cD6fH0jY5aE_15KzgI"}
)


def orks_checksum(body: str) -> str:
    """CRC-32 of the ASCII body, base62, most significant digit first, 6 characters."""
    n = zlib.crc32(body.encode("ascii"))
    out = []
    for _ in range(6):
        n, r = divmod(n, 62)
        out.append(BASE62[r])
    return "".join(reversed(out))


def is_valid_orks_key(value: str) -> bool:
    """True if ``value`` (optionally ``secret-token:`` prefixed) has a valid ORKS checksum."""
    if value[: len(_SCHEME)].lower() == _SCHEME:
        value = value[len(_SCHEME):]
    if not value.isascii() or value.count("_") != 3 or value in SPEC_TEST_VECTORS:
        return False
    body, _, check = value.rpartition("_")
    return len(check) == 6 and orks_checksum(body) == check
