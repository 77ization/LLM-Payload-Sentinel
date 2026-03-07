"""Flask integration example for LLM-Payload-Sentinel."""

from __future__ import annotations

from flask import Flask, jsonify, request

from llm_payload_sentinel import PayloadValidationError, SentinelMiddleware

app = Flask(__name__)
sentinel = SentinelMiddleware()


@app.route("/chat", methods=["POST"])
def chat() -> tuple[object, int]:
    payload = request.get_json(force=True, silent=False)
    try:
        safe_payload = sentinel.process_or_raise(payload)
    except PayloadValidationError as exc:
        return (jsonify(exc.result.as_dict()), 400)
    return (jsonify({"accepted": True, "payload": safe_payload}), 200)
