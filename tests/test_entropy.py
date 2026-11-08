"""
Tests for Shannon entropy calculation, token extraction, and secret masking.
"""

from secret_scanner.entropy import (
    extract_high_entropy_tokens,
    mask_line_content,
    mask_secret,
    shannon_entropy,
)


def test_shannon_entropy_empty():
    assert shannon_entropy("") == 0.0


def test_shannon_entropy_uniform():
    # A string of identical characters has 0 entropy
    assert shannon_entropy("aaaaaaaaaaaa") == 0.0


def test_shannon_entropy_two_symbols():
    # Alternating binary string has entropy of 1.0 bit
    assert round(shannon_entropy("abababab"), 2) == 1.0


def test_shannon_entropy_high_randomness():
    # Random base64 string
    high_rand = "c2VjcmV0X3Rlc3RfMTIzNDU2Nzg5MDEyMzQ1Ng=="
    score = shannon_entropy(high_rand)
    assert score > 4.0


def test_mask_secret_under_twelve_chars():
    # Secrets under 12 characters are 100% masked to prevent exposing short credentials
    assert mask_secret("short") == "*****"
    assert mask_secret("12345678") == "********"
    assert mask_secret("12345678901") == "***********"


def test_mask_secret_twelve_to_twenty_four():
    masked = mask_secret("1234567890abcdef")  # 16 chars
    assert len(masked) == 16
    assert masked.startswith("12")
    assert masked.endswith("ef")
    assert masked[2:-2] == "*" * 12


def test_mask_secret_scaled_aws_key():
    from tests.conftest import FAKE_AWS_KEY
    masked = mask_secret(FAKE_AWS_KEY)  # 20 chars
    assert len(masked) == len(FAKE_AWS_KEY)
    assert masked.startswith("AK")
    assert masked.endswith("LE")
    assert masked[2:-2] == "*" * 16
    assert "IOSFODNN7EXAMP" not in masked


def test_mask_secret_over_twenty_four():
    # Secrets > 24 chars: 3 prefix + '*' + 3 suffix
    token = "abcdefghijklmnopqrstuvwxyz1234"  # 30 chars
    masked = mask_secret(token)
    assert len(masked) == 30
    assert masked.startswith("abc")
    assert masked.endswith("234")
    assert masked[3:-3] == "*" * 24


def test_mask_line_content():
    from tests.conftest import FAKE_AWS_KEY
    line = f"export AWS_ACCESS_KEY_ID='{FAKE_AWS_KEY}'"
    sanitized = mask_line_content(line, FAKE_AWS_KEY)
    assert FAKE_AWS_KEY not in sanitized
    assert "AK" in sanitized
    assert "LE" in sanitized


def test_extract_high_entropy_tokens():
    text = "api_token = '7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f' # comment"
    tokens = extract_high_entropy_tokens(text, threshold=3.5, min_length=20)
    assert len(tokens) >= 1
    assert any(t[0].startswith("7f8a9b") for t in tokens)


def test_extract_high_entropy_ignores_uuid():
    text = "item_id = '123e4567-e89b-12d3-a456-426614174000'"
    tokens = extract_high_entropy_tokens(text, threshold=3.0)
    assert len(tokens) == 0


def test_extract_high_entropy_ignores_repetitive_tokens():
    text = "divider = '------------------------------------'"
    tokens = extract_high_entropy_tokens(text, threshold=3.0)
    assert len(tokens) == 0


def test_extract_high_entropy_ignores_assignment_operators():
    """Verify that mid-token equals signs (variable assignments) are not lumped into giant tokens."""
    text = "severity_weight=SEVERITY_WEIGHT.get(rule.severity.upper(), 0)"
    tokens = extract_high_entropy_tokens(text, threshold=4.0, min_length=20)
    assert len(tokens) == 0


def test_extract_high_entropy_ignores_file_paths_and_shell_vars():
    """Verify that shell script file paths with slashes and extensions are ignored."""
    text = 'chmod +x "$SCRIPT_DIR/setup-archlinux.sh"'
    tokens = extract_high_entropy_tokens(text, threshold=4.0)
    assert len(tokens) == 0

    text2 = 'include = "src/components/navigation-bar.tsx"'
    tokens2 = extract_high_entropy_tokens(text2, threshold=4.0)
    assert len(tokens2) == 0


def test_extract_high_entropy_ignores_placeholders():
    """Verify common developer placeholders and dummy values are not flagged as high-entropy secrets."""
    placeholders = [
        'API_KEY = "YOUR_API_KEY_HERE_PLEASE_REPLACE"',
        'TOKEN = "placeholder_token_value_xyz123456"',
        'KEY = "CHANGEME_CHANGEME_1234567890"',
        'SECRET = "dummy_secret_value_for_testing_only"',
        'SAMPLE = "sample_access_token_1234567890"',
    ]
    for p in placeholders:
        tokens = extract_high_entropy_tokens(p, threshold=3.5)
        assert len(tokens) == 0, f"Expected 0 findings for placeholder: {p}"


def test_extract_high_entropy_ignores_repetitive_base64_blobs():
    """Verify repetitive base64 filler or padding strings are filtered out."""
    repetitive = [
        'PADDING = "================================"',
        'BLOB = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="',
        'ZEROS = "00000000000000000000000000000000"',
    ]
    for r in repetitive:
        tokens = extract_high_entropy_tokens(r, threshold=3.0)
        assert len(tokens) == 0, f"Expected 0 findings for repetitive data: {r}"
