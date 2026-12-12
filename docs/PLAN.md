# Agentic Governance — Build Plan

A lightweight, standalone Deterministic Policy Gateway for AI Agents (simplified AGP). Compiles natural-language policy documents into deterministic Cedar policies, verifies them before activation, and enforces them at runtime on every MCP tool call with zero LLM calls on the hot path.

## Success metrics

- **Latency:** Sub-5ms p99 decision latency on `POST /validate` (local `cedarpy`, zero LLM calls).
- **Enforcement:** 0% unauthorized tool execution under the adversarial prompt-injection evaluation suite.
- **End-to-end loop:** Plain-English policy doc -> extracted Cedar rules + tests -> pre-activation verification -> `ACTIVE` enforcement on live MCP calls -> visible in the audit log UI.

## Core design

### Policy lifecycle

`DRAFT` -> `VERIFIED` -> `ACTIVE`

- `DRAFT`: Created manually or via `POST /extract`. Editable; never enforced on `/validate`, testable via `/simulate`.
- `VERIFIED`: Passed syntax/schema checks, generated allow/deny test cases, and conflict/shadowed-`forbid` checks.
- `ACTIVE`: Enforced by `POST /validate`. Only `VERIFIED` policies can be activated.

### SQLite tables (minimal)

- `policies`: `id`, `name`, `source_doc`, `cedar_text`, `status` (`DRAFT` | `VERIFIED` | `ACTIVE`), `created_at`, `updated_at`, `activated_at`.
- `policy_tests`: `id`, `policy_id`, `description`, `principal`, `action`, `resource`, `context_json`, `expected_verdict` (`ALLOW` | `DENY`).
- `decisions` (append-only): `id`, `timestamp`, `principal`, `tool`, `arguments_json`, `verdict` (`ALLOW` | `DENY`), `matched_policy_ids_json`, `latency_ms`, `mode` (`enforce` | `shadow`).

### MCP-to-Cedar mapping

Each intercepted MCP `tools/call` maps to a `/validate` payload:
- `principal`: Agent or client binding identifier (e.g., `Agent::"support-bot"`).
- `action`: MCP tool name (e.g., `Action::"process_refund"`).
- `resource`: Target entity or server/tool resource (e.g., `Tool::"orders/process_refund"`).
- `context`: Tool call arguments normalized for Cedar evaluation (e.g., `{"amount": 600, "order_id": "ord_123"}`).

---

## Phased build plan

### Phase 1 — Decision Core (`backend/`) — DONE

Build the deterministic authorization engine and policy store.

- [x] Scaffold `backend/` with Python 3.12+, FastAPI, `cedarpy`, SQLite, and `pytest`.
- [x] Implement SQLite schema and Policy CRUD with lifecycle states (`DRAFT`, `VERIFIED`, `ACTIVE`), including minimal syntax-check `POST /policies/{id}/verify` gating `/activate`.
- [x] Implement `POST /validate`: evaluate `(principal, action, resource, context)` against `ACTIVE` Cedar policies using `cedarpy`; record every decision in the append-only `decisions` table with latency in ms. Fail closed (`DENY`) on errors or malformed inputs.
- [x] Implement `POST /simulate`: dry-run evaluation against specified draft/candidate rules without writing to `decisions`.
- [x] Add `GET /decisions` to query the append-only audit log.
- [x] Write unit tests covering `permit`, `forbid` overrides, default-deny, malformed inputs, and `/simulate` audit-log isolation.

**Done when:** `pytest` passes offline and `POST /validate` deterministically evaluates sample Cedar policies with sub-5ms local latency. *(Verified: 10/10 offline tests pass; local `/validate` p99 < 5ms.)*

### Phase 2 — MCP Runtime Gateway + Demo Tool Server (`gateway/`, `demo-mcp/`) — DONE

Enforce policies at the MCP protocol boundary and prove credential isolation.

- [x] Build `demo-mcp/`: a small upstream MCP server (`stdio`) exposing orders/refunds tools (`create_order`, `process_refund`, `delete_order`) that requires an upstream API key.
- [x] Build `gateway/` (TypeScript + `@modelcontextprotocol/sdk`):
  - Proxy `stdio` MCP traffic between any MCP client (Claude Code, Cursor, or test client) and `demo-mcp`. (Streamable HTTP optional later.)
  - Hold upstream tool API keys in gateway config/env so the agent never sees raw credentials.
  - Intercept every `tools/call`, map tool + arguments to `POST /validate`, forward only on `ALLOW`, and return a structured denial reason on `DENY`.
  - Fail closed by default for unmapped/ungoverned tools or backend unavailability.
  - Support a `shadow` mode flag that logs `DENY` verdicts while forwarding calls for safe rollout.
- [x] Write integration tests proving:
  - Authorized calls (e.g., `create_order`, `process_refund` <= $500) succeed end-to-end.
  - Prompt-injected unauthorized calls (e.g., `process_refund` > $500, `delete_order`) are deterministically blocked before reaching `demo-mcp`.
  - Unmapped tools and API downtime fail closed.

**Done when:** An unauthorized tool call never reaches `demo-mcp`, and the decision is recorded in `backend/` with matched policy IDs. *(Verified: 6/6 E2E integration tests pass against live `backend/` + `gateway/` + `demo-mcp/`.)*

### Phase 3 — LLM Extraction & Pre-Activation Verification (`backend/`) — DONE

Turn plain-English policy docs into verified Cedar rules safely.

- [x] Implement `POST /extract`: accept markdown or PDF policy text and call an LLM (behind a thin swappable client interface) to produce draft Cedar rules plus auto-generated `ALLOW`/`DENY` test cases stored in `policy_tests`.
- [x] Implement the pre-activation verifier (`POST /policies/{id}/verify` and enforcement gate on `/activate`):
  - Validate Cedar syntax and schema.
  - Execute all associated allow/deny test cases against the candidate policy.
  - Check for rule conflicts and shadowed `forbid` rules (or policies that never match).
  - Block transition to `VERIFIED` / `ACTIVE` if any check fails, returning structured diagnostics.
- [x] Write offline tests (with a fake LLM client) covering extraction parsing, syntax/schema rejection, failing test rejection, conflict detection, and clean activation.

**Done when:** A plain-English refund policy document compiles into draft Cedar + tests, broken/conflicting drafts are blocked from activation, and verified policies activate cleanly. *(Verified: 17/17 offline backend tests pass with `FakeExtractorClient`, including PDF extraction, schema/test/conflict rejection, and stale-verify activation gating.)*

### Phase 4 — Minimal Studio UI & Benchmarks (`studio/`, `benchmarks/`) — DONE

Add operator visibility and measurable runtime proof.

- [x] Build `studio/` (React + Vite + Tailwind) with three views only:
  1. **Policies:** Policy list with lifecycle badges, Cedar editor, verify/activate controls, and doc-to-rule extractor upload/paste.
  2. **Simulator:** Interactive dry-run form calling `POST /simulate` against draft or active policies.
  3. **Audit Log:** Real-time decision log with allow/deny counts, latency stats, and filtering.
- [x] Build `benchmarks/latency.py`: measure p50/p95/p99 `POST /validate` latency across representative policies and payloads.
- [x] Build `benchmarks/adversarial_eval.py`: run a suite of prompt-injection / policy-violation scenarios against the enforced gateway and report unauthorized execution rate (target: 0%).

**Done when:** All 3 UI views work against the local API, `/validate` p99 is under 5ms, and adversarial eval reports 0% unauthorized execution. *(Verified: `studio/` builds cleanly with zero TS errors; `/validate` eval p99 = 0.349ms / HTTP RTT p99 = 2.230ms; adversarial eval = 15/15 blocked, 0.0% unauthorized execution, 3/3 benign controls passed.)*

---

## Deliberately skipped (keep scope tight)

- Multi-tenant organizations and RBAC
- Custom OAuth authorization server
- LLM credit billing or payments
- Vector search (Milvus, etc.)
- Multi-cloud blob storage

## Optional stretch goals (pick one after Phase 4)

- [ ] **Formal conflict checker:** Add a lightweight Z3 (`z3-solver`) or Lean 4 check to formally prove no contradictory or unreachable rules exist before activation.
- [ ] **Admin MCP server:** Expose 5–6 scoped MCP tools (`list_policies`, `extract_policy`, `simulate`, `view_decisions`) so Claude Code can author and test policies directly without touching active rules.

## Settled Phase 1 decisions

1. **LLM provider for `POST /extract` (Phase 3):** OpenRouter (OpenAI-compatible API) behind a thin swappable client interface.
2. **Cedar schema & context normalization:** Entity types `Agent`, `Action`, `Tool`. Context normalization maps `bool -> bool`, `int -> Cedar long` (64-bit checked), `float -> Cedar decimal(...)` (4 decimal places, finite/bounds checked), `str -> str`, nested `dict`/`list` recursively (`None` keys omitted from dicts; `None` in lists fails closed).
3. **Lifecycle gating in Phase 1:** `DRAFT -> VERIFIED -> ACTIVE` enforced via minimal syntax-check `POST /policies/{id}/verify` (expanded with test execution and conflict checks in Phase 3). Editing `cedar_text` on an `ACTIVE` or `VERIFIED` policy resets it to `DRAFT`.
4. **Gateway transport (Phase 2):** Start with `stdio` only; add Streamable HTTP only if needed after Phase 2 passes.
