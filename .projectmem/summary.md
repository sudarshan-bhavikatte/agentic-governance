# projectmem - agentic-governance

_Last updated: 2026-12-12_

## Project purpose
Lightweight, standalone Deterministic Policy Gateway for AI Agents (simplified AGP). Compiles natural-language policy documents into deterministic **Cedar** policies, verifies them before activation, and enforces them at runtime on every **MCP** tool call with zero LLM calls on the hot path.

## Recent issues
- [DONE] #legacy_d677 Legacy issue: fix(compiler): infer rhs_attribute when ordering operator gets identifier string (fixed)
- [DONE] #legacy_bc26 Legacy issue: fix(extractor): tighten Cedar syntax rules and add 1-shot syntax repair retry (fixed)
- [DONE] #legacy_b026 Legacy issue: fix(backend): fail-closed active conflict parse, atomic rollback, upload cap, and TOCTOU guard (fixed)
- [DONE] #legacy_4ebd Legacy issue: fix(gateway): harden fail-closed argument/prototype checks, strict response guard, and cleanup (fixed)
- [DONE] #legacy_1dcc Legacy issue: fix(compiler,engine): support numeric strings, ISO-8601 datetimes, and rhs_attribute (fixed)
- [DONE] #legacy_1092 Legacy issue: refactor(studio,benchmarks): fix verify banner reset bug, dedupe handlers and benchmark harness (fixed)

## Decisions
- No decisions logged yet.

## Notes
- feat(backend): implement Phase 1 deterministic Cedar Decision Core
- refactor(backend): collapse validate branches, make lifecycle transitions atomic, tighten types
- feat(gateway,demo-mcp): implement Phase 2 MCP Runtime Gateway and demo-mcp server
- feat(backend): implement Phase 3 LLM extraction and pre-activation verifier
- feat(studio,benchmarks): implement Phase 4 Studio UI, latency and adversarial benchmarks
- feat(scripts): add run.sh launcher with safe .env parsing and clean shutdown
- feat(backend): add deterministic structured-rule to Cedar compiler (AGP pattern)
- feat(studio): populate simulator demo presets from generated policies and tests

## Key files
- `backend/app/main.py`
- `README.md`
- `backend/app/engine.py`
- `backend/app/extractor.py`
- `backend/app/db.py`
- `docs/PLAN.md`
- `AGENTS.md`
- `backend/tests/test_phase3.py`
- `backend/app/models.py`
- `CHANGELOG.md`
- `TODO.md`
- `backend/pyproject.toml`
- `studio/src/components/SimulatorView.tsx`
- `studio/vite.config.ts`
- `backend/app/compiler.py`
- `backend/app/__init__.py`
- `backend/uv.lock`
- `backend/tests/test_api.py`
- `gateway/src/policy.ts`
- `gateway/src/proxy.ts`

## Open questions
- None logged yet.
