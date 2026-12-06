---
name: agenticsec-qa-gate
description: Run linting, strict static type checking, unit tests, and verification checks across the AgenticSec backend. Use before committing or after completing any feature or bug fix.
---

# AgenticSec Quality Gate

Run the following commands from `backend/` via `uv` and fix all errors before reporting completion:

1. Format and lint:
   `uv run ruff check . --fix`
2. Static type checking:
   `uv run mypy src`
3. Unit test suite:
   `uv run pytest -v`

## Rules
- Do not add `# type: ignore` or `# noqa` to silence real errors.
- Ensure every new module in `backend/src/agenticsec/` has corresponding unit tests in `backend/tests/`.
