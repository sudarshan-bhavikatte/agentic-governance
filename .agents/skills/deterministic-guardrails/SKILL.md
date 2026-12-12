---
name: deterministic-guardrails
description: >-
  Use when modifying or extending policy extraction, Cedar compilation,
  pre-activation formal verification, or runtime denial explanations in
  agentic-governance. Enforces MenTaL-style anti-drift symbol grounding,
  untrusted document sanitization, Z3 pre-activation checks, and zero-LLM
  AST-based denial back-translation.
---

# Deterministic Guardrails Workflow

Apply these checks whenever modifying `backend/app/extractor.py`,
`backend/app/compiler.py`, `backend/app/verifier.py`, `backend/app/formal.py`,
`backend/app/engine.py`, or `gateway/src/policy.ts`.

## 1. Anti-Drift Policy Extraction (MenTaL Pattern)

1. **Sanitize untrusted policy documents** before prompt assembly: strip NUL
   and non-whitespace control characters and wrap policy text in explicit
   `<policy_document>...</policy_document>` delimiters.
2. **Ground symbols when a `SymbolRegistry` is provided**:
   - Inject allowed principals, actions, resources, and context attributes into
     the extraction prompt and require a `concept_map` (`phrase -> symbol`).
   - Validate all compiled `StructuredRule` slots and condition attributes
     deterministically in `compiler.py` (`validate_rules_against_registry`).
   - Feed any unregistered-symbol `CompileError` back into the 1-shot repair
     loop; never silently accept drifted synonyms.

## 2. Formal Pre-Activation Verification (Off Hot Path)

1. Run Z3 checks only in `POST /policies/{id}/verify` and `/activate` — never
   during `POST /validate`.
2. Check every candidate statement for **satisfiability** (reject contradictory
   arithmetic/boolean guards like `amount > 500 && amount < 100`).
3. For every `(permit, forbid)` pair where `forbid` scope subsumes `permit`
   scope, prove `permit_cond AND NOT forbid_cond` is satisfiable; if `unsat`,
   block activation as a semantic shadowed permit.
4. Over-approximate unsupported Cedar expressions (e.g., `like` wildcards) as
   unconstrained boolean atoms so formal verification never causes false
   rejections.

## 3. Deterministic Right-to-Explanation (Zero LLM on Hot Path)

1. Pre-compute statement summaries from the Cedar JSON AST inside
   `compile_policy_set()` so `/validate` does zero extra parsing.
2. On `DENY`, derive `explanation` deterministically from:
   - Fail-closed errors (highest priority),
   - Matched `forbid` statement summary + offending context values, or
   - Scope-matched `permit` statement whose condition failed + actual values
     (or explicit "no active permit covers this scope" message).
3. Propagate `explanation` unchanged through `/validate`, `/simulate`, SQLite
   `decisions`, MCP gateway `formatDenial`, and Studio UI.

## Verification

Run all offline checks after changes:

1. `uv run --directory backend pytest -v`
2. `npm --prefix demo-mcp run build && npm --prefix gateway test`
3. `npm --prefix studio run build`
4. `backend/.venv/bin/python benchmarks/latency.py` (confirm `/validate` p99 < 5ms)

