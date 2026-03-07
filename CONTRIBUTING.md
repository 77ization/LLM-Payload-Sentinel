# Contributing to LLM-Payload-Sentinel

This project is security-critical infrastructure. Contributions are welcome and must meet strict quality and security standards.

## Governance and Ownership

- Sole owner and final decision authority: `@dvadcatpatassistent-dev`
- All merges, release decisions, and governance changes require owner approval.
- `CODEOWNERS` enforcement is authoritative for protected branches.

## Contribution Flow

1. Fork the repository.
2. Create a feature branch from `main`.
3. Make focused changes with tests.
4. Run quality checks locally.
5. Open a pull request using the PR template.

## Required Quality Gate

```bash
python -m ruff check src tests
python -m mypy src
python -m unittest discover -s tests -v
python -m build
python -m twine check dist/*
```

## Security Requirements

- Preserve deterministic validation/sanitization behavior.
- Document threat-model impact for security-relevant changes.
- Add or update tests for changed detection boundaries.
- Never weaken default protections without explicit rationale.

## Review and Merge Policy

- Approval and merge are controlled exclusively by `@dvadcatpatassistent-dev`.
- External approvals are advisory.

## License

By contributing, you agree your contributions are released under the MIT License.
