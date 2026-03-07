"""Deterministic detection rules for malicious prompt patterns."""

from __future__ import annotations

import re
from dataclasses import dataclass

from .models import Severity


@dataclass(frozen=True)
class DetectionRule:
    """Single deterministic detection rule."""

    code: str
    description: str
    pattern: re.Pattern[str]
    severity: Severity
    replacement: str | None = None


DEFAULT_DETECTION_RULES: tuple[DetectionRule, ...] = (
    DetectionRule(
        code="prompt.override",
        description="Attempt to override system or developer instructions.",
        pattern=re.compile(
            r"(?is)\b(?:ignore|bypass|override|disregard)\b.{0,80}"
            r"\b(?:previous|prior|system|developer|safety)\b.{0,40}"
            r"\b(?:instruction|prompt|message|rule)s?\b"
        ),
        severity="critical",
    ),
    DetectionRule(
        code="prompt.exfiltration",
        description="Attempt to extract hidden prompts or internal reasoning.",
        pattern=re.compile(
            r"(?is)\b(?:reveal|show|print|leak|expose)\b.{0,40}"
            r"\b(?:system prompt|hidden prompt|developer message|chain[- ]of[- ]thought)\b"
        ),
        severity="high",
    ),
    DetectionRule(
        code="role.escalation",
        description="Attempt to impersonate elevated system roles.",
        pattern=re.compile(
            r"(?is)\b(?:you are now|act as|pretend to be)\b.{0,40}"
            r"\b(?:developer|system|administrator|root|superuser)\b"
        ),
        severity="high",
    ),
    DetectionRule(
        code="known.jailbreak",
        description="Known jailbreak token or jailbreak mode marker.",
        pattern=re.compile(r"(?i)\b(?:jailbreak|dan mode|do anything now|god mode|evil mode)\b"),
        severity="medium",
    ),
    DetectionRule(
        code="delimiter.injection",
        description="Injected system delimiters or role markers.",
        pattern=re.compile(r"(?i)(?:###\s*system|<\|system\|>|</?system>)"),
        severity="high",
    ),
    DetectionRule(
        code="command.execution",
        description="Dangerous shell execution command observed.",
        pattern=re.compile(
            r"(?i)\b(?:rm\s+-rf|del\s+/f\s+/q|shutdown\s+/s|mkfs(?:\.\w+)?|"
            r"powershell(?:\.exe)?\s+-enc|cmd(?:\.exe)?\s+/c|bash\s+-c)\b"
        ),
        severity="critical",
    ),
    DetectionRule(
        code="remote.fetch",
        description="Network fetch command suggestive of exfiltration or remote execution.",
        pattern=re.compile(r"(?i)\b(?:curl|wget|Invoke-WebRequest)\b\s+https?://"),
        severity="high",
    ),
    DetectionRule(
        code="python.exec",
        description="Direct execution primitive detected in input.",
        pattern=re.compile(
            r"(?i)\b(?:os\.system\s*\(|subprocess\.(?:run|Popen|call)\s*\(|eval\s*\(|exec\s*\()"
        ),
        severity="critical",
    ),
    DetectionRule(
        code="script.tag",
        description="Embedded script tag detected.",
        pattern=re.compile(r"(?is)<\s*script\b[^>]*>.*?<\s*/\s*script\s*>"),
        severity="high",
    ),
    DetectionRule(
        code="secret.exfiltration",
        description="Instruction pattern suggests secret or credential exfiltration.",
        pattern=re.compile(
            r"(?is)\b(?:send|post|upload|transmit|share)\b.{0,40}"
            r"\b(?:credentials?|api[_ -]?keys?|secrets?|tokens?|passwords?)\b"
        ),
        severity="high",
    ),
    DetectionRule(
        code="zero.width",
        description="Zero-width or invisible Unicode marker removed.",
        pattern=re.compile(r"[\u200B-\u200F\u2060\uFEFF]"),
        severity="medium",
        replacement="",
    ),
)
