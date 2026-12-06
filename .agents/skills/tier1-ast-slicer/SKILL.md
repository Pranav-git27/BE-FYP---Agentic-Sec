---
name: tier1-ast-slicer
description: Implement or modify Tier 1 SARIF 2.1.0 ingestion, py-tree-sitter Python CST parsing, intra-procedural backward slicing, comment stripping, and 2,000-token context bounding. Use when working on backend/src/agenticsec/tier1/ or static analysis inputs.
---

# Tier 1: Deterministic Analysis & AST Slicing

## Responsibilities
1. **SARIF 2.1.0 Ingestion:** Validate Semgrep SARIF JSON strictly. Normalize each result into a Pydantic `Finding` (`id`, `rule_id`, `cwe`, `severity`, `file_path`, `start_line`, `end_line`, `message`). Fail fast with exit code 1 on malformed SARIF.
2. **Tree-sitter Parsing:** Use `py-tree-sitter` with `tree-sitter-python`. Locate the vulnerable sink node (`v_sink`) from `[start_line, end_line]`.
3. **Backward Slicing:** Compute an intra-procedural backward slice over def-use and control-dependency edges in the enclosing function, plus statically resolvable one-hop caller argument assignments.
4. **Prompt-Injection Hardening:** Strip all natural-language comments and docstrings from the sliced code while preserving original line-number mappings.
5. **Token Bounding:** Enforce `tau_max = 2000` tokens. If exceeded, prune statements farthest from `v_sink` by AST graph distance first and set `truncated = True`.

## Verification
- Slicing a typical Python file must complete in `< 1.0s`.
- Write unit tests in `backend/tests/test_tier1.py` covering malformed SARIF rejection, comment stripping, and token truncation.
