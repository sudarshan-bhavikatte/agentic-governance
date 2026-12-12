# Changelog

## [0.1.0] - Phase 1: Decision Core (`backend/`)

### Added
- Scaffolded `backend/` with FastAPI, `cedarpy`, SQLite, `uvicorn`, and offline `pytest` suite (`uv` managed).
- Added SQLite schema (`policies`, `policy_tests`, append-only `decisions`) with thread-safe connection locking and WAL mode.
- Implemented Policy CRUD with enforced lifecycle transitions (`DRAFT -> VERIFIED -> ACTIVE`), minimal syntax-check `POST /policies/{id}/verify`, `/activate`, and `/deactivate`.
- Implemented Cedar evaluator with compiled `ACTIVE` PolicySet caching, DB policy ID mapping, and MCP context normalization (`float -> Cedar decimal` 4dp, `int -> 64-bit long`, nested dicts/lists).
- Implemented fail-closed `POST /validate` (zero LLM calls, sub-5ms p99 local latency, strict JSON audit logging), isolated dry-run `POST /simulate`, and filterable `GET /decisions`.
- Added 10 offline unit tests covering `permit`, `forbid` overrides, default-deny, lifecycle gating, malformed inputs / `NaN` fail-closed handling, `/simulate` audit isolation, multi-statement policies, and sub-5ms p99 latency.
