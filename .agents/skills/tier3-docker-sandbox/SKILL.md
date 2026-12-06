---
name: tier3-docker-sandbox
description: Implement or debug Tier 3 rootless Docker sandbox execution, pytest baseline vs patched regression testing, Semgrep re-scanning, and human-gated GitHub PR payloads. Use when working on backend/src/agenticsec/tier3/.
---

# Tier 3: Isolated Sandboxed Verification

## Container Isolation Requirements
Provision ephemeral rootless Docker containers with:
- `--network none` (zero egress).
- Read-only base filesystem with writable in-memory `tmpfs` workdir for the repo copy.
- Hard resource caps: `2 CPUs`, `2 GB RAM`, `120s` wall-clock timeout.

## Dual-Verification Acceptance Predicate
A candidate patch `delta_p` transitions to `AWAITING_APPROVAL` if and only if:
1. `git apply --check` and `git apply` succeed cleanly.
2. `pytest` passes all baseline-passing tests (pre-existing failures excluded from regression count).
3. Semgrep re-scan with the identical ruleset confirms the original `Finding` is gone and no new finding of equal or higher severity was introduced.

## Failure & Delivery
- On test or re-scan failure, capture stderr/stdout and Semgrep diff as structured feedback for Tier 2 (if `k < 3`), else mark `UNRESOLVED`.
- Never auto-merge. Hold PR payload behind a human approval gate (with offline disk-export fallback).
