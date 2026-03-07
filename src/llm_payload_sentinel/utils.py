"""Utility helpers for payload conversion and boundary analysis."""

from __future__ import annotations

import json
import re
from collections.abc import Mapping, Sequence

_MULTISPACE_RE = re.compile(r"[ \t]{2,}")


def is_sequence_payload(value: object) -> bool:
    """Return True for list-like payload values excluding text/bytes."""
    return isinstance(value, Sequence) and not isinstance(value, (str, bytes, bytearray))


def to_text(payload: object) -> str:
    """Convert payload to a canonical text representation."""
    if payload is None:
        return "null"
    if isinstance(payload, str):
        return payload
    if isinstance(payload, (bytes, bytearray)):
        return bytes(payload).decode("utf-8", errors="replace")
    if isinstance(payload, Mapping) or is_sequence_payload(payload):
        try:
            return json.dumps(payload, ensure_ascii=False, separators=(",", ":"), sort_keys=True, default=str)
        except (TypeError, ValueError):
            return str(payload)
    return str(payload)


def inspect_structure(payload: object, max_items: int) -> tuple[int, int]:
    """Return (max_depth, item_count) for structured payloads."""
    if not isinstance(payload, Mapping) and not (
        isinstance(payload, Sequence) and not isinstance(payload, (str, bytes, bytearray))
    ):
        return (1, 0)

    max_depth = 1
    item_count = 0
    seen_container_ids: set[int] = set()
    stack: list[tuple[object, int]] = [(payload, 1)]

    while stack:
        current, depth = stack.pop()
        current_id = id(current)
        if current_id in seen_container_ids:
            continue
        seen_container_ids.add(current_id)

        if depth > max_depth:
            max_depth = depth

        if isinstance(current, Mapping):
            for value in current.values():
                item_count += 1
                if item_count > max_items:
                    return (max_depth, item_count)
                if isinstance(value, Mapping) or (
                    isinstance(value, Sequence) and not isinstance(value, (str, bytes, bytearray))
                ):
                    stack.append((value, depth + 1))
            continue

        if isinstance(current, Sequence) and not isinstance(current, (str, bytes, bytearray)):
            for value in current:
                item_count += 1
                if item_count > max_items:
                    return (max_depth, item_count)
                if isinstance(value, Mapping) or (
                    isinstance(value, Sequence) and not isinstance(value, (str, bytes, bytearray))
                ):
                    stack.append((value, depth + 1))

    return (max_depth, item_count)


def strip_unsafe_control_characters(text: str, allowed_controls: tuple[str, ...]) -> tuple[str, int]:
    """Remove disallowed control characters from text."""
    allowed_set = set(allowed_controls)
    kept: list[str] = []
    removed = 0

    for char in text:
        codepoint = ord(char)
        if (0 <= codepoint < 32 and char not in allowed_set) or codepoint == 127:
            removed += 1
            continue
        kept.append(char)

    return ("".join(kept), removed)


def compress_whitespace(text: str) -> str:
    """Normalize repeated spaces and tabs while preserving line breaks."""
    return _MULTISPACE_RE.sub(" ", text)


def find_disallowed_character_positions(
    text: str,
    allow_extended_unicode: bool,
    allowed_controls: tuple[str, ...],
    max_positions: int,
) -> tuple[int, ...]:
    """Return up to max_positions indexes that violate charset policy."""
    allowed_set = set(allowed_controls)
    invalid_positions: list[int] = []

    for index, char in enumerate(text):
        codepoint = ord(char)
        if allow_extended_unicode:
            is_invalid = (0 <= codepoint < 32 and char not in allowed_set) or codepoint == 127
        else:
            is_invalid = not (32 <= codepoint <= 126) and char not in allowed_set
        if is_invalid:
            invalid_positions.append(index)
            if len(invalid_positions) >= max_positions:
                break

    return tuple(invalid_positions)
