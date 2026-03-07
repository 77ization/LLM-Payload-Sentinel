# Use Cases

`LLM-Payload-Sentinel` should be inserted at the first trust boundary where untrusted instructions enter an LLM workflow.

## 1. Protecting Chat Endpoints

- Problem: user prompt injection attempts through chat APIs.
- Placement: after request parsing, before model routing.
- Outcome: malicious prompts are blocked or sanitized with issue metadata.

## 2. Screening Agent Instructions

- Problem: tool-enabled agents can be manipulated into unsafe actions.
- Placement: before planner/executor instruction handoff.
- Outcome: role escalation and command cues are neutralized early.

## 3. Pre-filtering RAG Queries

- Problem: retrieval queries can carry hidden policy-bypass instructions.
- Placement: before retrieval/reranking/context assembly.
- Outcome: suspicious queries are blocked before contaminating context.

## 4. CI Validation for Stored Prompts

- Problem: unsafe prompt fixtures can enter repositories and pipelines.
- Placement: CI stage prior to deployment.
- Outcome: CLI-based validation enforces deterministic policy checks.

## 5. Middleware for Internal AI APIs

- Problem: internal services have mixed trust upstream inputs.
- Placement: API gateway ingress middleware.
- Outcome: uniform policy controls and telemetry across services.
