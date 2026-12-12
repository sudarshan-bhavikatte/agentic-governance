# Agentic Governance

Lightweight, standalone Deterministic Policy Gateway for AI Agents (simplified AGP). Compiles natural-language policy documents into deterministic **Cedar** policies, verifies them before activation, and enforces them at runtime on every **MCP** tool call with zero LLM calls on the hot path.

## Status

- **Phase 1 — Decision Core (`backend/`):** Complete
- **Phase 2 — MCP Runtime Gateway + Demo Tool Server (`gateway/`, `demo-mcp/`):** Complete
- **Phase 3 — LLM Extraction & Pre-Activation Verification (`backend/`):** Next
- **Phase 4 — Minimal Studio UI & Benchmarks (`studio/`, `benchmarks/`):** Planned

See [docs/PLAN.md](docs/PLAN.md) for the full build plan.

## Quick Start (Backend)

```bash
uv sync --directory backend
uv run --directory backend uvicorn app.main:create_app --factory --reload
```

### Run Offline Tests

```bash
uv run --directory backend pytest -v
```

### Quick Start (MCP Gateway + Demo MCP)

```bash
npm --prefix demo-mcp install && npm --prefix demo-mcp run build
npm --prefix gateway install && npm --prefix gateway run build
UPSTREAM_API_KEY=demo-secret npm --prefix gateway start
```

### Run End-to-End Integration Tests

```bash
npm --prefix gateway test
```

### Key Endpoints (Phase 1)

- `POST /policies`, `GET /policies`, `GET /policies/{id}`, `PUT /policies/{id}`, `DELETE /policies/{id}` — Policy CRUD (`DRAFT` default; editing `cedar_text` resets to `DRAFT`).
- `POST /policies/{id}/verify` — Validate Cedar syntax (`DRAFT -> VERIFIED`).
- `POST /policies/{id}/activate`, `POST /policies/{id}/deactivate` — Activate (`VERIFIED -> ACTIVE`) or deactivate (`ACTIVE -> VERIFIED`).
- `POST /validate` — Deterministic runtime authorization against `ACTIVE` policies (zero LLM calls, fail-closed `DENY`, appends to `decisions`).
- `POST /simulate` — Dry-run evaluation against candidate `cedar_text`, specific `policy_ids`, or `ACTIVE` policies without writing to `decisions`.
- `GET /decisions` — Query append-only decision audit log.

