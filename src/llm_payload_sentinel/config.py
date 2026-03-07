"""Configuration models for LLM-Payload-Sentinel."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class SentinelConfig:
    """Runtime configuration for payload validation and sanitization."""

    max_payload_bytes: int = 8_192
    max_text_characters: int = 8_192
    max_nesting_depth: int = 6
    max_collection_items: int = 512
    allow_extended_unicode: bool = False
    block_on_high_risk: bool = True
    high_risk_score_threshold: int = 70
    redaction_token: str = "[REDACTED]"
    normalize_whitespace: bool = True
    allowed_control_characters: tuple[str, ...] = ("\n", "\r", "\t")
    max_reported_disallowed_characters: int = 6

    def __post_init__(self) -> None:
        if self.max_payload_bytes <= 0:
            raise ValueError("max_payload_bytes must be greater than 0")
        if self.max_text_characters <= 0:
            raise ValueError("max_text_characters must be greater than 0")
        if self.max_nesting_depth <= 0:
            raise ValueError("max_nesting_depth must be greater than 0")
        if self.max_collection_items <= 0:
            raise ValueError("max_collection_items must be greater than 0")
        if not 1 <= self.high_risk_score_threshold <= 100:
            raise ValueError("high_risk_score_threshold must be in range [1, 100]")
        if not self.redaction_token:
            raise ValueError("redaction_token cannot be empty")
        if self.max_reported_disallowed_characters <= 0:
            raise ValueError("max_reported_disallowed_characters must be greater than 0")
