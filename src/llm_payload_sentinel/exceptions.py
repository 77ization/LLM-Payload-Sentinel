"""Custom exceptions for LLM-Payload-Sentinel."""

from __future__ import annotations

from .models import ValidationResult


class SentinelError(RuntimeError):
    """Base class for all sentinel errors."""


class PayloadValidationError(SentinelError):
    """Raised when a payload is blocked by policy."""

    def __init__(self, result: ValidationResult) -> None:
        self.result = result
        super().__init__(f"Payload blocked with risk score {result.risk_score}.")
