"""Data models used by LLM-Payload-Sentinel."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

Severity = Literal["low", "medium", "high", "critical"]


@dataclass(frozen=True)
class PayloadIssue:
    """Single detection or boundary issue discovered during validation."""

    code: str
    message: str
    severity: Severity
    occurrences: int = 1

    def as_dict(self) -> dict[str, object]:
        return {
            "code": self.code,
            "message": self.message,
            "severity": self.severity,
            "occurrences": self.occurrences,
        }


@dataclass(frozen=True)
class ValidationResult:
    """Validation and sanitization output."""

    is_valid: bool
    blocked: bool
    risk_score: int
    issues: tuple[PayloadIssue, ...]
    sanitized_payload: object
    sanitized_text: str
    original_size_bytes: int
    sanitized_size_bytes: int

    def as_dict(self) -> dict[str, object]:
        return {
            "is_valid": self.is_valid,
            "blocked": self.blocked,
            "risk_score": self.risk_score,
            "issues": [issue.as_dict() for issue in self.issues],
            "sanitized_payload": self.sanitized_payload,
            "sanitized_text": self.sanitized_text,
            "original_size_bytes": self.original_size_bytes,
            "sanitized_size_bytes": self.sanitized_size_bytes,
        }
