"""Standalone CLI for LLM-Payload-Sentinel."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Optional, Sequence, TextIO, cast

from .config import SentinelConfig
from .validator import PayloadValidator


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="llm-payload-sentinel",
        description="Validate and sanitize LLM-bound payloads before pipeline execution.",
    )
    parser.add_argument("payload", nargs="?", help="Raw payload string. If omitted, stdin is used.")
    parser.add_argument("--file", dest="file_path", help="Read payload from file path.")
    parser.add_argument("--parse-json", action="store_true", help="Parse input payload as JSON before validation.")
    parser.add_argument("--allow-unicode", action="store_true", help="Allow extended Unicode characters.")
    parser.add_argument("--max-bytes", type=int, default=8_192, help="Maximum payload size in UTF-8 bytes.")
    parser.add_argument("--max-chars", type=int, default=8_192, help="Maximum payload length in Unicode characters.")
    parser.add_argument("--max-depth", type=int, default=6, help="Maximum nesting depth for structured payloads.")
    parser.add_argument("--max-items", type=int, default=512, help="Maximum total items for lists/maps.")
    parser.add_argument("--risk-threshold", type=int, default=70, help="Risk score threshold to block payloads.")
    parser.add_argument("--fail-on-invalid", action="store_true", help="Exit 1 when payload is invalid.")
    parser.add_argument("--pretty", action="store_true", help="Pretty-print JSON output.")
    return parser


def _read_raw_input(args: argparse.Namespace, in_stream: TextIO, err_stream: TextIO) -> str | None:
    file_path = cast(Optional[str], args.file_path)
    payload_arg = cast(Optional[str], args.payload)

    if file_path and payload_arg is not None:
        err_stream.write("error: provide either positional payload or --file, not both.\n")
        return None

    if file_path:
        try:
            return Path(file_path).read_text(encoding="utf-8")
        except OSError as exc:
            err_stream.write(f"error: failed reading file '{file_path}': {exc}\n")
            return None

    if payload_arg is not None:
        return payload_arg

    return in_stream.read()


def run_cli(
    argv: Sequence[str] | None = None,
    in_stream: TextIO = sys.stdin,
    out_stream: TextIO = sys.stdout,
    err_stream: TextIO = sys.stderr,
) -> int:
    """Run CLI entrypoint and return process exit code."""
    parser = _build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)

    raw_input = _read_raw_input(args, in_stream=in_stream, err_stream=err_stream)
    if raw_input is None:
        return 2

    payload: object = raw_input
    if args.parse_json:
        try:
            payload = json.loads(raw_input)
        except json.JSONDecodeError as exc:
            err_stream.write(f"error: invalid JSON input: {exc}\n")
            return 2

    config = SentinelConfig(
        max_payload_bytes=args.max_bytes,
        max_text_characters=args.max_chars,
        max_nesting_depth=args.max_depth,
        max_collection_items=args.max_items,
        allow_extended_unicode=args.allow_unicode,
        high_risk_score_threshold=args.risk_threshold,
    )
    validator = PayloadValidator(config=config)
    result = validator.validate(payload)

    json.dump(result.as_dict(), out_stream, ensure_ascii=False, indent=2 if args.pretty else None)
    out_stream.write("\n")

    if args.fail_on_invalid and (not result.is_valid):
        return 1
    if result.blocked:
        return 1
    return 0


def main() -> None:
    """CLI main function."""
    raise SystemExit(run_cli())
