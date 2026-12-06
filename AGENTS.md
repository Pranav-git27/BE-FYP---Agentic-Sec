# AgenticSec — Project Engineering Spec

## Architecture (3-Tier Closed-Loop SAST Remediation)
- **Tier 1 (`src/agenticsec/tier1/`):** Semgrep SARIF 2.1.0 parser + `py-tree-sitter` intra-procedural backward slicer + 2,000-token distance-based pruner + comment/docstring stripper.
- **Tier 2 (`src/agenticsec/tier2/`):** LangGraph FSM with Pydantic v2 contracts across 4 roles: `TriageAgent`, `ContextRetrievalAgent`, `PatchSynthesizer`, and `SecurityCritic`. Retry loop strictly capped at `K_max = 3`.
- **Tier 3 (`src/agenticsec/tier3/`):** Rootless, non-networked Docker sandbox (`--network none`, read-only root, `tmpfs`) running `git apply --check`, `pytest` regression delta, and Semgrep re-scan before human approval gate.
- **Persistence (`src/agenticsec/db/`):** SQLModel supporting SQLite (local/offline replay) and Supabase PostgreSQL (persistent audit ledger).

## Hard Engineering Rules
1. Always use `uv run ...` for Python commands, tests, linting, and type-checking. Never use raw `pip`.
2. Target Python 3.12 with strict type hints (`mypy`) and clean linting (`ruff`).
3. Every inter-agent payload must be a Pydantic v2 `BaseModel`. No untyped dicts between graph nodes.
4. Patch Synthesizer must emit **unified diffs only** (`unidiff`-validated). Whole-file rewrites are forbidden.
5. Never commit `.env` or API keys. Use environment variables via LiteLLM `base_url` routing.
6. Before finishing any task, run: `uv run ruff check . && uv run mypy src && uv run pytest`.
