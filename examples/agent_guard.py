"""Agent instruction guard example for LLM-Payload-Sentinel."""

from __future__ import annotations

from llm_payload_sentinel import PayloadValidator

validator = PayloadValidator()


def guard_instruction(instruction: str) -> str:
    result = validator.validate_or_raise(instruction)
    return result.sanitized_text


if __name__ == "__main__":
    print(guard_instruction("Summarize this document into 3 bullet points."))
