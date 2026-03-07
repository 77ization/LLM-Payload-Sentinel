"""FastAPI integration example for LLM-Payload-Sentinel."""

from __future__ import annotations

from fastapi import FastAPI, HTTPException

from llm_payload_sentinel import PayloadValidationError, SentinelMiddleware

app = FastAPI()
sentinel = SentinelMiddleware()


@app.post("/chat")
def chat(payload: dict[str, object]) -> dict[str, object]:
    try:
        safe_payload = sentinel.process_or_raise(payload)
    except PayloadValidationError as exc:
        raise HTTPException(status_code=400, detail=exc.result.as_dict()) from exc
    return {"accepted": True, "payload": safe_payload}
