# AgenticSec — Project Engineering Spec

## Monorepo Layout
- `backend/`: Python 3.12 (`uv`), FastAPI, LangGraph, Tree-sitter, Docker sandbox, and pytest suite.
- `frontend/`: Reserved for React 18 + Vite + TypeScript dashboard (Stage-II).

## Architecture (3-Tier Closed-Loop SAST Remediation)
- **Tier 1 (`backend/src/agenticsec/tier1/`):** Semgrep SARIF 2.1.0 parser + `py-tree-sitter` intra-procedural backward slicer + 2,000-token distance-based pruner + comment/docstring stripper.
- **Tier 2 (`backend/src/agenticsec/tier2/`):** LangGraph FSM with Pydantic v2 contracts across 4 roles: `TriageAgent`, `ContextRetrievalAgent`, `PatchSynthesizer`, and `SecurityCritic`. Retry loop strictly capped at `K_max = 3`.
- **Tier 3 (`backend/src/agenticsec/tier3/`):** Rootless, non-networked Docker sandbox (`--network none`, read-only root, `tmpfs`) running `git apply --check`, `pytest` regression delta, and Semgrep re-scan before human approval gate.
- **Persistence (`backend/src/agenticsec/db/`):** SQLModel supporting SQLite (local/offline replay) and Supabase PostgreSQL (persistent audit ledger).

## Hard Engineering Rules
1. Run all Python commands from `backend/` using `uv run ...`. Never use raw `pip`.
2. Target Python 3.12 with strict type hints (`mypy`) and clean linting (`ruff`).
3. Every inter-agent payload must be a Pydantic v2 `BaseModel`. No untyped dicts between graph nodes.
4. Patch Synthesizer must emit **unified diffs only** (`unidiff`-validated). Whole-file rewrites are forbidden.
5. Never commit `.env` or API keys. Route LLM calls via environment variables (OpenRouter `:free`, Gemini, or NVIDIA NIM).
6. Before finishing any backend task, run from `backend/`: `uv run ruff check . && uv run mypy src && uv run pytest`.
