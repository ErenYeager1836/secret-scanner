"""
Tests for matching logic, regex detection rules, and entropy filters using synthetic test secrets.
All secrets are dynamically composed in tests/conftest.py to protect against push protection false positives.
"""

from secret_scanner.matcher import ContentMatcher
from secret_scanner.rules import RuleEngine
from tests.conftest import (
    FAKE_AWS_KEY,
    FAKE_DB_URL,
    FAKE_GH_CLASSIC,
    FAKE_GH_FINE,
    FAKE_GOOGLE_KEY,
    FAKE_SLACK_TOKEN,
    FAKE_STRIPE_KEY,
)


def test_matcher_detects_aws_access_key(default_engine: RuleEngine):
    matcher = ContentMatcher(rule_engine=default_engine)
    line = f"AWS_ACCESS_KEY_ID = '{FAKE_AWS_KEY}'"
    findings = matcher.scan_line(line=line, line_number=1, file_path="config.py")

    assert len(findings) == 1
    aws_findings = [f for f in findings if f.rule_id == "aws-access-key-id"]
    assert len(aws_findings) == 1
    assert aws_findings[0].severity == "CRITICAL"
    assert "AK" in aws_findings[0].masked_secret
    assert "OSFODNN7EXA" not in aws_findings[0].masked_secret


def test_matcher_deduplicates_overlapping_rules_keeps_higher_severity(default_engine: RuleEngine):
    matcher = ContentMatcher(rule_engine=default_engine)
    # This line matches both aws-access-key-id (CRITICAL) and generic-password-assignment (MEDIUM)
    line = f"AWS_SECRET_KEY = '{FAKE_AWS_KEY}'"
    findings = matcher.scan_line(line=line, line_number=1, file_path="settings.py")

    assert len(findings) == 1
    assert findings[0].rule_id == "aws-access-key-id"
    assert findings[0].severity == "CRITICAL"
    assert findings[0].masked_secret.startswith("AK")


def test_matcher_detects_github_classic_pat(default_engine: RuleEngine):
    matcher = ContentMatcher(rule_engine=default_engine)
    line = f"GITHUB_TOKEN={FAKE_GH_CLASSIC}"
    findings = matcher.scan_line(line=line, line_number=12, file_path="deploy.sh")

    gh_findings = [f for f in findings if f.rule_id == "github-pat-classic"]
    assert len(gh_findings) == 1
    assert gh_findings[0].severity == "CRITICAL"


def test_matcher_detects_github_fine_grained_pat(default_engine: RuleEngine):
    matcher = ContentMatcher(rule_engine=default_engine)
    line = f"auth_header = 'Bearer {FAKE_GH_FINE}'"
    findings = matcher.scan_line(line=line, line_number=5, file_path="api.py")

    pat_findings = [f for f in findings if f.rule_id == "github-pat-fine-grained"]
    assert len(pat_findings) == 1


def test_matcher_detects_private_key_header(default_engine: RuleEngine):
    matcher = ContentMatcher(rule_engine=default_engine)
    line = "-----BEGIN " + "RSA PRIVATE KEY-----"
    findings = matcher.scan_line(line=line, line_number=1, file_path="id_rsa")

    key_findings = [f for f in findings if f.rule_id == "private-key-header"]
    assert len(key_findings) == 1
    assert key_findings[0].severity == "CRITICAL"


def test_matcher_detects_slack_bot_token(default_engine: RuleEngine):
    matcher = ContentMatcher(rule_engine=default_engine)
    line = f"SLACK_BOT_TOKEN='{FAKE_SLACK_TOKEN}'"
    findings = matcher.scan_line(line=line, line_number=42, file_path="bot.py")

    slack_findings = [f for f in findings if f.rule_id == "slack-bot-token"]
    assert len(slack_findings) == 1


def test_matcher_detects_stripe_key(default_engine: RuleEngine):
    matcher = ContentMatcher(rule_engine=default_engine)
    line = f"stripe.api_key = '{FAKE_STRIPE_KEY}'"
    findings = matcher.scan_line(line=line, line_number=8, file_path="billing.py")

    stripe_findings = [f for f in findings if f.rule_id == "stripe-api-key"]
    assert len(stripe_findings) == 1


def test_matcher_detects_google_api_key(default_engine: RuleEngine):
    matcher = ContentMatcher(rule_engine=default_engine)
    line = f"const mapsKey = '{FAKE_GOOGLE_KEY}';"
    findings = matcher.scan_line(line=line, line_number=3, file_path="map.js")

    g_findings = [f for f in findings if f.rule_id == "google-api-key"]
    assert len(g_findings) == 1


def test_matcher_detects_database_uri(default_engine: RuleEngine):
    matcher = ContentMatcher(rule_engine=default_engine)
    line = f"DATABASE_URL={FAKE_DB_URL}"
    findings = matcher.scan_line(line=line, line_number=2, file_path=".env")

    db_findings = [f for f in findings if f.rule_id == "database-connection-uri"]
    assert len(db_findings) == 1


def test_matcher_clean_code_no_false_positives(default_engine: RuleEngine):
    matcher = ContentMatcher(rule_engine=default_engine)
    clean_lines = [
        "import os, sys",
        "def calculate_total(price, tax):",
        "    return price * (1 + tax)",
        "LOG_LEVEL = 'INFO'",
        "class UserController(BaseController):",
    ]
    for idx, line in enumerate(clean_lines, start=1):
        findings = matcher.scan_line(line=line, line_number=idx, file_path="controller.py")
        assert len(findings) == 0


def test_matcher_ignores_placeholders_and_dummy_tokens(default_engine: RuleEngine):
    """Verify that common placeholder tokens are not flagged by entropy heuristics."""
    matcher = ContentMatcher(rule_engine=default_engine)
    placeholder_lines = [
        'API_KEY = "YOUR_API_KEY_HERE_PLACEHOLDER_KEY"',
        'AUTH_TOKEN = "placeholder_access_token_value_xyz"',
        'AWS_SECRET = "CHANGEME_CHANGEME_CHANGEME_123"',
        'SAMPLE_KEY = "dummy_token_for_local_testing_only"',
    ]
    for idx, line in enumerate(placeholder_lines, start=1):
        findings = matcher.scan_line(line=line, line_number=idx, file_path="config.py")
        assert len(findings) == 0, f"Expected 0 findings for: {line}"


def test_matcher_respects_inline_comment_suppressions(default_engine: RuleEngine):
    """Verify inline comments (# nosec, # secret-scanner:ignore) suppress findings."""
    matcher = ContentMatcher(rule_engine=default_engine)
    suppressed_lines = [
        f"AWS_KEY = '{FAKE_AWS_KEY}'  # nosec",
        f"GH_TOKEN = '{FAKE_GH_CLASSIC}'  # secret-scanner:ignore",
        f"STRIPE_KEY = '{FAKE_STRIPE_KEY}'  # pragma: allowlist secret",
    ]
    for idx, line in enumerate(suppressed_lines, start=1):
        findings = matcher.scan_line(line=line, line_number=idx, file_path="test_auth.py")
        assert len(findings) == 0, f"Expected suppression for: {line}"


def test_real_looking_secrets_with_test_dummy_changeme_reported(default_engine: RuleEngine):
    """Prove that real-looking secrets whose line or token contains words like
    'test', 'dummy', or 'changeme' are still detected and reported.
    Placeholder filtering must NOT suppress secrets based on variable names,
    comments, or coincidental substring matches inside high-entropy tokens.
    """
    matcher = ContentMatcher(rule_engine=default_engine, enable_entropy=True)

    test_cases = [
        # 1. Regex secret with variable name containing "test"
        (f"test_github_token = '{FAKE_GH_CLASSIC}'", "github-pat-classic"),
        # 2. Regex secret with variable name containing "dummy"
        (f"dummy_aws_key = '{FAKE_AWS_KEY}'", "aws-access-key-id"),
        # 3. Regex secret with comment containing "changeme"
        (f"stripe_key = '{FAKE_STRIPE_KEY}'  # changeme before production deploy", "stripe-api-key"),
        # 4. High-entropy secret token containing coincidental "dummy" substring
        ("RAW_PAYLOAD = 'a8fB3_dummy_K92mQxLpZ1049vB7e'", "high-entropy-secret"),
        # 5. High-entropy secret token containing coincidental "fake" substring
        ("TOKEN_BLOB = 'kJ9w_fake_P28mQ10xZbVrT49sL'", "high-entropy-secret"),
        # 6. High-entropy base64 secret on line with "test" variable name
        ("test_signature_secret = 'bXktdmVyeS1zZWNyZXQta2V5LTEyMzQ1Njc4OTA='", "high-entropy-secret"),
    ]

    for line, expected_rule in test_cases:
        findings = matcher.scan_line(line=line, line_number=1, file_path="app/settings.py")
        assert len(findings) >= 1, f"Secret was incorrectly dropped for line: {line}"
        rule_ids = [f.rule_id for f in findings]
        assert expected_rule in rule_ids, f"Expected rule {expected_rule} in {rule_ids} for line: {line}"


def test_snippet_masks_every_secret_on_the_line(default_engine):
    from tests.conftest import FAKE_AWS_KEY, FAKE_GH_CLASSIC

    matcher = ContentMatcher(rule_engine=default_engine)
    line = f"AWS={FAKE_AWS_KEY} GH={FAKE_GH_CLASSIC}"

    findings = matcher.scan_line(line=line, line_number=1, file_path="two.env")

    assert len(findings) >= 2
    for finding in findings:
        assert FAKE_AWS_KEY not in finding.line_content
        assert FAKE_GH_CLASSIC not in finding.line_content
