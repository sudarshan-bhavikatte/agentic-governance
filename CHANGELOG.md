# Changelog

## [0.2.0] - Phase 2: MCP Runtime Gateway & Demo Tool Server (`gateway/`, `demo-mcp/`)

### Added
- Built `demo-mcp/` upstream `stdio` MCP server exposing `create_order`, `process_refund`, and `delete_order`, requiring `UPSTREAM_API_KEY` with unified auth/audit guarding.
- Built `gateway/` TypeScript MCP proxy (`@modelcontextprotocol/sdk`) over `stdio`:
  - Injects `UPSTREAM_API_KEY` into upstream child process env only and redacts secrets from upstream results and errors.
  - Intercepts `tools/call`, maps tool + arguments to `POST /validate`, forwards only on `ALLOW` (or policy `DENY` in `shadow` mode), and returns structured `POLICY_DENIED` errors on `DENY`.
  - Fails closed on unmapped/ungoverned tools and backend unavailability/errors.
- Added 6 end-to-end integration tests (`gateway/tests/integration.test.ts`) running against live `backend/`, `gateway/`, and `demo-mcp/` processes.

## [0.1.0] - Phase 1: Decision Core (`backend/`)

### Added
- Scaffolded `backend/` with FastAPI, `cedarpy`, SQLite, `uvicorn`, and offline `pytest` suite (`uv` managed).
- Added SQLite schema (`policies`, `policy_tests`, append-only `decisions`) with thread-safe connection locking and WAL mode.
- Implemented Policy CRUD with enforced lifecycle transitions (`DRAFT -> VERIFIED -> ACTIVE`), minimal syntax-check `POST /policies/{id}/verify`, `/activate`, and `/deactivate`.
- Implemented Cedar evaluator with compiled `ACTIVE` PolicySet caching, DB policy ID mapping, and MCP context normalization (`float -> Cedar decimal` 4dp, `int -> 64-bit long`, nested dicts/lists).
- Implemented fail-closed `POST /validate` (zero LLM calls, sub-5ms p99 local latency, strict JSON audit logging), isolated dry-run `POST /simulate`, and filterable `GET /decisions`.
- Added 10 offline unit tests covering `permit`, `forbid` overrides, default-deny, lifecycle gating, malformed inputs / `NaN` fail-closed handling, `/simulate` audit isolation, multi-statement policies, and sub-5ms p99 latency.

