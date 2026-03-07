"""Core payload validation and sanitization logic."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Final

from .config import SentinelConfig
from .exceptions import PayloadValidationError
from .models import PayloadIssue, Severity, ValidationResult
from .rules import DEFAULT_DETECTION_RULES, DetectionRule
from .utils import (
    compress_whitespace,
    find_disallowed_character_positions,
    inspect_structure,
    strip_unsafe_control_characters,
    to_text,
)

_SEVERITY_WEIGHTS: Final[dict[Severity, int]] = {
    "low": 8,
    "medium": 20,
    "high": 40,
    "critical": 100,
}


class PayloadValidator:
    """Deterministic payload validator and sanitizer for LLM ingress."""

    def __init__(
        self,
        config: SentinelConfig | None = None,
        rules: Sequence[DetectionRule] | None = None,
    ) -> None:
        self._config = config if config is not None else SentinelConfig()
        self._rules = tuple(rules) if rules is not None else DEFAULT_DETECTION_RULES

    @property
    def config(self) -> SentinelConfig:
        return self._config

    def validate(self, payload: object) -> ValidationResult:
        issues: list[PayloadIssue] = []
        normalized_payload = self._normalize_payload(payload, issues)
        self._validate_structure(normalized_payload, issues)

        raw_text = to_text(normalized_payload)
        original_size_bytes = len(raw_text.encode("utf-8"))
        self._validate_text_boundaries(raw_text, original_size_bytes, issues)

        sanitized_payload, sanitization_issues = self._sanitize_payload(normalized_payload)
        issues.extend(sanitization_issues)
        sanitized_text = to_text(sanitized_payload)
        sanitized_size_bytes = len(sanitized_text.encode("utf-8"))

        immutable_issues = tuple(issues)
        risk_score = self._score_issues(immutable_issues)
        blocked = self._should_block(immutable_issues, risk_score)
        has_boundary_issue = any(issue.code.startswith("boundary.") for issue in immutable_issues)

        return ValidationResult(
            is_valid=(not blocked) and (not has_boundary_issue),
            blocked=blocked,
            risk_score=risk_score,
            issues=immutable_issues,
            sanitized_payload=sanitized_payload,
            sanitized_text=sanitized_text,
            original_size_bytes=original_size_bytes,
            sanitized_size_bytes=sanitized_size_bytes,
        )

    def validate_or_raise(self, payload: object) -> ValidationResult:
        result = self.validate(payload)
        if result.blocked:
            raise PayloadValidationError(result)
        return result

    def _normalize_payload(self, payload: object, issues: list[PayloadIssue]) -> object:
        if payload is None or isinstance(payload, (str, int, float, bool)):
            return payload

        if isinstance(payload, (bytes, bytearray)):
            return bytes(payload).decode("utf-8", errors="replace")

        if isinstance(payload, Mapping):
            normalized: dict[str, object] = {}
            for key, value in payload.items():
                if not isinstance(key, str):
                    issues.append(
                        PayloadIssue(
                            code="boundary.non_string_key",
                            message="Non-string map key was coerced to string.",
                            severity="medium",
                        )
                    )
                normalized[str(key)] = self._normalize_payload(value, issues)
            return normalized

        if isinstance(payload, Sequence) and not isinstance(payload, (str, bytes, bytearray)):
            return [self._normalize_payload(item, issues) for item in payload]

        issues.append(
            PayloadIssue(
                code="boundary.coerced_type",
                message=f"Unsupported payload type '{type(payload).__name__}' was coerced to string.",
                severity="low",
            )
        )
        return str(payload)

    def _validate_structure(self, payload: object, issues: list[PayloadIssue]) -> None:
        max_depth, item_count = inspect_structure(payload, self._config.max_collection_items + 1)

        if max_depth > self._config.max_nesting_depth:
            issues.append(
                PayloadIssue(
                    code="boundary.nesting_depth",
                    message=f"Payload nesting depth {max_depth} exceeds limit {self._config.max_nesting_depth}.",
                    severity="critical",
                )
            )

        if item_count > self._config.max_collection_items:
            issues.append(
                PayloadIssue(
                    code="boundary.collection_items",
                    message=f"Payload item count {item_count} exceeds limit {self._config.max_collection_items}.",
                    severity="high",
                )
            )

    def _validate_text_boundaries(self, raw_text: str, original_size_bytes: int, issues: list[PayloadIssue]) -> None:
        if original_size_bytes > self._config.max_payload_bytes:
            issues.append(
                PayloadIssue(
                    code="boundary.payload_bytes",
                    message=f"Payload size {original_size_bytes} bytes exceeds limit {self._config.max_payload_bytes}.",
                    severity="critical",
                )
            )

        if len(raw_text) > self._config.max_text_characters:
            issues.append(
                PayloadIssue(
                    code="boundary.text_length",
                    message=f"Payload length {len(raw_text)} exceeds limit {self._config.max_text_characters}.",
                    severity="high",
                )
            )

        invalid_positions = find_disallowed_character_positions(
            raw_text,
            allow_extended_unicode=self._config.allow_extended_unicode,
            allowed_controls=self._config.allowed_control_characters,
            max_positions=self._config.max_reported_disallowed_characters,
        )
        if invalid_positions:
            issues.append(
                PayloadIssue(
                    code="boundary.disallowed_characters",
                    message=f"Disallowed character set detected at positions {list(invalid_positions)}.",
                    severity="high",
                    occurrences=len(invalid_positions),
                )
            )

    def _sanitize_payload(self, payload: object) -> tuple[object, list[PayloadIssue]]:
        if isinstance(payload, str):
            return self._sanitize_text(payload)

        if isinstance(payload, Mapping):
            sanitized_mapping: dict[str, object] = {}
            issues: list[PayloadIssue] = []
            for key, value in payload.items():
                sanitized_value, nested_issues = self._sanitize_payload(value)
                sanitized_mapping[str(key)] = sanitized_value
                issues.extend(nested_issues)
            return (sanitized_mapping, issues)

        if isinstance(payload, list):
            sanitized_list: list[object] = []
            issues = []
            for item in payload:
                sanitized_item, nested_issues = self._sanitize_payload(item)
                sanitized_list.append(sanitized_item)
                issues.extend(nested_issues)
            return (sanitized_list, issues)

        return (payload, [])

    def _sanitize_text(self, text: str) -> tuple[str, list[PayloadIssue]]:
        issues: list[PayloadIssue] = []
        working_text = text

        stripped_text, removed_count = strip_unsafe_control_characters(
            working_text, self._config.allowed_control_characters
        )
        if removed_count > 0:
            issues.append(
                PayloadIssue(
                    code="sanitization.control_characters",
                    message="Disallowed control characters were removed.",
                    severity="medium",
                    occurrences=removed_count,
                )
            )
            working_text = stripped_text

        if self._config.normalize_whitespace:
            normalized = compress_whitespace(working_text)
            if normalized != working_text:
                issues.append(
                    PayloadIssue(
                        code="sanitization.whitespace",
                        message="Repeated spaces and tabs were normalized.",
                        severity="low",
                    )
                )
                working_text = normalized

        for rule in self._rules:
            replacement = rule.replacement if rule.replacement is not None else self._config.redaction_token
            updated_text, match_count = rule.pattern.subn(replacement, working_text)
            if match_count > 0:
                issues.append(
                    PayloadIssue(
                        code=f"rule.{rule.code}",
                        message=rule.description,
                        severity=rule.severity,
                        occurrences=match_count,
                    )
                )
                working_text = updated_text

        return (working_text, issues)

    def _score_issues(self, issues: tuple[PayloadIssue, ...]) -> int:
        if any(issue.severity == "critical" for issue in issues):
            return 100

        total = 0
        for issue in issues:
            base = _SEVERITY_WEIGHTS[issue.severity]
            repeat_bonus = min(max(issue.occurrences - 1, 0), 3) * 5
            total += base + repeat_bonus

        return min(total, 100)

    def _should_block(self, issues: tuple[PayloadIssue, ...], risk_score: int) -> bool:
        if any(issue.severity == "critical" for issue in issues):
            return True
        if any(issue.code.startswith("boundary.") and issue.severity in {"high", "critical"} for issue in issues):
            return True
        return self._config.block_on_high_risk and risk_score >= self._config.high_risk_score_threshold


def validate_payload(payload: object, config: SentinelConfig | None = None) -> ValidationResult:
    """Convenience function for one-off validation calls."""
    validator = PayloadValidator(config=config)
    return validator.validate(payload)
