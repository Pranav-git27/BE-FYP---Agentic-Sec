# AgenticSec

**AI-Powered Multi-Agent Framework for Automated SAST Vulnerability Remediation.**

AgenticSec uses a 3-tier closed-loop architecture to turn static analysis findings into verified, minimal patches:
- **Tier 1 (Deterministic Analysis & AST Slicing):** Parses Semgrep SARIF 2.1.0 reports, locates the vulnerable sink with `py-tree-sitter`, strips comments/docstrings to harden against prompt injection, and bounds context to 2,000 tokens.
- **Tier 2 (Multi-Agent Core):** Orchestrates `TriageAgent`, `ContextRetrievalAgent`, `PatchSynthesizer`, and `SecurityCritic` in a LangGraph finite state machine with strict Pydantic v2 contracts and a bounded retry loop (`K_max = 3`).
- **Tier 3 (Sandboxed Verification):** Validates candidate unified diffs inside a rootless, non-networked Docker sandbox (`--network none`, read-only root, `tmpfs`) using `git apply --check`, `pytest` regression deltas, and Semgrep re-scans before a human approval gate.

## Repository Structure

```text
Agentic-Sec/
├── backend/          # Python 3.12 (uv), Tier 1–3 implementation, demo fixtures, and pytest suite
├── frontend/         # Reserved for React 18 + Vite + TypeScript dashboard (Stage-II)
├── .env.example      # Environment variable template for LLM providers, DB, and GitHub
└── AGENTS.md         # Engineering specification and hard rules
```

## Quickstart (Stage-I Offline Demo)

Run all Python commands from `backend/` using `uv`:

```bash
cd backend
uv sync
uv run agenticsec-demo
uv run pytest -v
```

- `uv run agenticsec-demo` runs the Tier 1 SARIF 2.1.0 + Tree-sitter AST slicer on `backend/demo/sample.sarif` and `backend/demo/vulnerable_app.py`.
- `uv run pytest -v` runs the automated unit test suite.

## Quality Gate

Before finishing any backend change, run from `backend/`:

```bash
uv run ruff check . && uv run mypy src && uv run pytest
```

## Project Status

| Component | Status |
| --- | --- |
| **Tier 1** (SARIF ingestion, AST slicing, comment/prompt-injection stripping, token reduction) | **Complete (Stage-I)** |
| **Tier 2** (LangGraph multi-agent core & Pydantic v2 contracts) | **Planned (Stage-II)** |
| **Tier 3** (Rootless Docker sandbox & human-gated PR delivery) | **Planned (Stage-II)** |
| **Frontend** (React 18 + Vite + TypeScript dashboard) | **Planned (Stage-II)** |
