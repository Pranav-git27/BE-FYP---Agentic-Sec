---
name: tier2-langgraph-agents
description: Build or update the Tier 2 LangGraph finite state machine, Pydantic v2 agent schemas, Triage, Context Retrieval, Patch Synthesizer, and Security Critic agents. Use when working on src/agenticsec/tier2/.
---

# Tier 2: Schema-Constrained Multi-Agent Core

## Core Schemas (Pydantic v2)
- `Finding`, `ContextBundle`, `PatchCandidate`, `CriticReport` (`verdict: Literal["ACCEPT", "REVISE", "REJECT"]`, `feedback: str`).

## Agent Roles & Constraints
1. **TriageAgent:** Check reachability and sanitizer dominance. Suppressed false positives must log `(finding_id, confidence, rationale, evidence_lines)` to the audit store and transition to `SUPPRESSED`.
2. **ContextRetrievalAgent:** Resolve referenced symbols, signatures, imports, and in-repo sanitizers from the Tree-sitter symbol table into `ContextBundle`.
3. **PatchSynthesizer:** Output minimal unified diffs targeting only the affected file/function. Validate with `unidiff` and `git apply --check`.
4. **SecurityCritic (Deterministic First):** Before any LLM call, programmatically reject patches that:
   - Fail Python AST parsing.
   - Introduce suppression directives (`# nosemgrep`, `# nosec`, `# noqa`).
   - Delete the flagged sink statement outright.
   - Break function signatures or exceed diff size limits.
   Invoke LLM semantic critique only after deterministic invariants pass.
5. **Bounded Loop:** Cap Synthesizer <-> Critic iterations at `K_max = 3`. On exhaustion, transition to `UNRESOLVED`.

## Routing
- Use LiteLLM / OpenAI-compatible SDK with configurable per-role model tiers (`small` for Triage/Retrieval, `strong` for Synthesizer/Critic).
