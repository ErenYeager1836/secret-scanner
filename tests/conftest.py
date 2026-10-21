"""
Pytest configuration and test fixtures for secret-scanner.
All test credentials are dynamically assembled synthetic dummies across
multiple string segments to prevent triggering repository push-protection scanners.
"""

import pytest
from secret_scanner.rules import RuleEngine, load_default_rules

# Dynamically concatenated synthetic tokens for automated testing
FAKE_AWS_KEY = "AK" + "IA" + "IOSFODNN7EXAMPLE"
FAKE_AWS_SECRET = "wJalrXUtnFEMI/K7MDENG/bPxRfiCY" + "EXAMPLEKEY"
FAKE_GH_CLASSIC = "gh" + "p_" + "fake12345678901234567890123456789012"
FAKE_GH_FINE = (
    "github"
    + "_pat_"
    + "11AAAAAAA0123456789012_"
    + "abcdefghijklmnopqrstuvwxyz0123456789012345678901234567890123"
)
FAKE_SLACK_TOKEN = (
    "xo" + "xb-" + "123456789012" + "-123456789012-" + "abcdefghijklmnopqrstuvwx"
)
FAKE_STRIPE_KEY = "sk" + "_test_" + "51AbcdEFG1234567890hijklmnOPQ"
FAKE_GOOGLE_KEY = "AI" + "za" + "SyDummyFakeKeyForTestingPurposes123"
FAKE_DB_URL = "postgresql://app_admin:superSecretP@ssw0rd!@" + "db.internal:5432/main"


@pytest.fixture
def default_engine() -> RuleEngine:
    return RuleEngine(rules=load_default_rules())
