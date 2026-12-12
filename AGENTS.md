# AGENTS.md

Guidance for coding agents working in this repository.

## Project overview

**Agentic Governance** is a lightweight, standalone Deterministic Policy Gateway for AI Agents (simplified AGP). Instead of trusting an LLM to self-enforce business rules, it compiles natural-language policy documents into deterministic **Cedar** policies, validates them before activation, and enforces them at runtime on every **MCP** tool call with zero LLM calls on the hot path.

## Hard rules (never break these)

- **Zero LLM calls on the runtime hot path:** `POST /validate` and MCP `tools/call` interception must be strictly deterministic and local (`cedarpy` + SQLite). Never invoke an LLM during authorization decisions.
- **Fail-closed by default:** Unmapped or ungoverned tools, malformed inputs, Cedar evaluation errors, or gateway-to-API failures must return `DENY`. Only an explicit `shadow` mode flag may forward denied calls, and it must still log the `DENY` verdict.
- **No unverified activation:** A policy cannot transition to `ACTIVE` without passing the pre-activation verifier (Cedar syntax/schema check, generated allow/deny test cases, and conflict / shadowed-`forbid` checks).
- **Credential isolation:** Upstream MCP tool API keys live in the MCP Runtime Gateway only. The AI agent or MCP client must never receive raw upstream credentials.
- **Append-only audit log:** Decision logs are append-only. `POST /simulate` is a dry run and must never write to the decision log.
- **Anti-drift symbol grounding:** When a `SymbolRegistry` is supplied to policy extraction, every compiled principal, action, resource, and context attribute must match the registered allowlist; reject unregistered symbols deterministically before returning a draft.
- **Deterministic denial explanations:** Plain-language denial explanations (`explanation`) must be generated deterministically from the compiled Cedar AST and request context — never via an LLM or RAG call on the `/validate` hot path.
- **Keep scope tight:** Do not add multi-tenant orgs/RBAC, custom OAuth authorization servers, LLM billing/credits, vector databases, or multi-cloud storage.

## Architecture (3 components)

```
MCP Client (Claude Code / Cursor / Demo Agent)
        |  stdio (or Streamable HTTP)
        v
MCP Runtime Gateway (gateway/ — TypeScript + @modelcontextprotocol/sdk)
  - Holds upstream tool API keys
  - Intercepts tools/call -> POST /validate
  - Forwards on ALLOW; returns structured denial on DENY
        |                               |
        | HTTP                          | stdio
        v                               v
Policy & Decision API (backend/)   Upstream MCP Server (demo-mcp/)
  - Python + FastAPI + cedarpy       - Orders/refunds demo tools:
  - SQLite (policies, tests, log)      create_order, process_refund,
  - DRAFT -> VERIFIED -> ACTIVE        delete_order
  - /validate, /simulate, /extract
        ^
        | HTTP
Minimal Studio UI (studio/ — React + Vite + Tailwind, Phase 4)
  - 3 views: Policies & Extractor, Simulator, Decision Audit Log
```

## Planned repository layout

- `backend/` — FastAPI app, `cedarpy` evaluator, SQLite storage, policy lifecycle, pre-activation verifier, and LLM-powered `/extract`.
- `gateway/` — TypeScript MCP proxy intercepting `tools/call` and enforcing decisions from `backend/`.
- `demo-mcp/` — Small upstream MCP server (orders/refunds) used for end-to-end testing and prompt-injection demos.
- `studio/` — Minimal 3-view React + Vite + Tailwind UI (Phase 4).
- `benchmarks/` — Latency benchmark (`POST /validate` p50/p99) and adversarial prompt-injection evaluation suite (Phase 4).

## Status and workflow

- Current status: **All 4 core phases complete (`backend/`, `gateway/`, `demo-mcp/`, `studio/`, `benchmarks/`).** See [docs/PLAN.md](docs/PLAN.md) for optional post-Phase 4 stretch goals.
- Run all backend tests offline with `backend/.venv/bin/pytest -v backend/tests/` (or `uv run --directory backend pytest -v`).
- Build and run Phase 2 integration tests with `npm --prefix demo-mcp run build && npm --prefix gateway test`.
- Build Studio UI with `npm --prefix studio run build` (or run dev server with `npm --prefix studio run dev`).
- Run Phase 4 benchmarks with `backend/.venv/bin/python benchmarks/latency.py` and `backend/.venv/bin/python benchmarks/adversarial_eval.py`.
- Start backend locally with `uv run --directory backend uvicorn app.main:create_app --factory --reload`.
- Start MCP gateway locally over `stdio` with `UPSTREAM_API_KEY=demo-key npm --prefix gateway start`.
- Work one phase at a time. Do not start the next phase until the current phase's verification checks pass.
- Keep `.env` minimal: secrets and paths only (LLM API key for `/extract`, SQLite path, upstream demo tool keys for `gateway/`). Never commit `.env` or runtime SQLite databases.

## Testing and verification expectations

- **Unit tests (offline):** Every backend endpoint and verifier rule must be tested offline with no live LLM calls (mock or fake the extractor LLM in tests). Always cover `permit`, `forbid` overrides, malformed inputs, fail-closed behavior, and `/simulate` audit isolation.
- **Integration tests:** Verify the TypeScript gateway blocks unauthorized `tools/call` requests before they reach `demo-mcp` and forwards authorized ones with credentials injected.
- **Benchmarks (Phase 4):** Measure p50/p99 `/validate` latency (target: sub-5ms) and run the adversarial prompt-injection suite (target: 0% unauthorized execution).

## Phase execution

- **Sub tasks:** Divide the phase into smaller tasks and execute them one by one.
- **Verification:** For each sub-task, verify that it meets the phase exit criteria.
- **Update Plan.md:** Update [PLAN.md](PLAN.md) with the progress and next steps.
- **Update exit criteria:** Update the exit criteria for the current phase to include any new requirements or considerations discovered during the build.
- **Update AGENTS.md:** Update [AGENTS.md](AGENTS.md) with any changes to the build process or expectations.
- **Commit:** Commit the changes to git with a clear and concise commit message.
- **Update CHANGELOG.md:** Update [CHANGELOG.md](CHANGELOG.md) with the changes made in the current phase.
- **Update README.md:** Update [README.md](README.md) with any changes to the build process or expectations.
- **Update TODO.md:** Update [TODO.md](TODO.md) with any changes to the build process or expectations.
- **After completion:** Run [thermo-nuclear-code-quality-review](slashCommand;thermo-nuclear-code-quality-review) on the entire project directory to ensure the code quality is up to standard. And fix the blockers and issues raised by [thermo-nuclear-code-quality-review](slashCommand;thermo-nuclear-code-quality-review). 