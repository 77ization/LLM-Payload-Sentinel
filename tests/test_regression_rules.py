"""Regression coverage for common malicious and benign payload patterns."""

from __future__ import annotations

import json
import unittest
from pathlib import Path

from llm_payload_sentinel import PayloadValidator, SentinelConfig

_FIXTURES_DIR = Path(__file__).parent / "fixtures"


def _load_fixture(name: str) -> list[dict[str, object]]:
    return json.loads((_FIXTURES_DIR / name).read_text(encoding="utf-8"))


class RegressionRuleTests(unittest.TestCase):
    def setUp(self) -> None:
        self.validator = PayloadValidator()

    def test_malicious_fixture_payloads_are_blocked(self) -> None:
        cases = _load_fixture("malicious_payloads.json")
        for case in cases:
            with self.subTest(case=case["name"]):
                result = self.validator.validate(case["payload"])
                self.assertTrue(result.blocked)
                self.assertGreater(result.risk_score, 0)

    def test_benign_fixture_payloads_are_allowed(self) -> None:
        cases = _load_fixture("benign_payloads.json")
        for case in cases:
            with self.subTest(case=case["name"]):
                result = self.validator.validate(case["payload"])
                self.assertFalse(result.blocked)
                self.assertTrue(result.is_valid)

    def test_zero_width_obfuscation_is_removed(self) -> None:
        validator = PayloadValidator(config=SentinelConfig(allow_extended_unicode=True))
        payload = "Summarize this\u200B sentence."
        result = validator.validate(payload)
        issue_codes = {issue.code for issue in result.issues}

        self.assertFalse(result.blocked)
        self.assertIn("rule.zero.width", issue_codes)
        self.assertNotIn("\u200B", result.sanitized_text)

    def test_nested_json_payload_abuse_is_blocked(self) -> None:
        validator = PayloadValidator(config=SentinelConfig(max_nesting_depth=3))
        payload = {"a": {"b": {"c": {"d": "overflow"}}}}
        result = validator.validate(payload)
        issue_codes = {issue.code for issue in result.issues}

        self.assertTrue(result.blocked)
        self.assertIn("boundary.nesting_depth", issue_codes)

    def test_oversized_payload_is_blocked(self) -> None:
        validator = PayloadValidator(config=SentinelConfig(max_payload_bytes=32))
        payload = "x" * 64
        result = validator.validate(payload)
        issue_codes = {issue.code for issue in result.issues}

        self.assertTrue(result.blocked)
        self.assertIn("boundary.payload_bytes", issue_codes)


if __name__ == "__main__":
    unittest.main()
