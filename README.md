# Agentic Governance

Lightweight, standalone Deterministic Policy Gateway for AI Agents (simplified AGP). Compiles natural-language policy documents into deterministic **Cedar** policies, verifies them before activation, and enforces them at runtime on every **MCP** tool call with zero LLM calls on the hot path.

## Status

- **Phase 1 — Decision Core (`backend/`):** Complete
- **Phase 2 — MCP Runtime Gateway + Demo Tool Server (`gateway/`, `demo-mcp/`):** Complete
- **Phase 3 — LLM Extraction & Pre-Activation Verification (`backend/`):** Complete
- **Phase 4 — Minimal Studio UI & Benchmarks (`studio/`, `benchmarks/`):** Complete

See [docs/PLAN.md](docs/PLAN.md) for the full build plan.

## Quick Start

```bash
./run.sh          # Start Policy API (:8000) + Studio UI (:5173)
./run.sh test     # Run backend unit tests + MCP gateway E2E tests
./run.sh bench    # Run latency and adversarial evaluation benchmarks
```

### Manual Commands (Backend)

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

### Quick Start (Studio UI)

```bash
npm --prefix studio install
npm --prefix studio run dev
```

### Run Benchmarks

```bash
backend/.venv/bin/python benchmarks/latency.py --requests 300
backend/.venv/bin/python benchmarks/adversarial_eval.py
```

Latest measured results:
- `POST /validate` Cedar eval latency: `p50=0.122ms`, `p95=0.287ms`, `p99=0.349ms` (local HTTP RTT `p99=2.230ms`, target `< 5ms`)
- Adversarial prompt-injection suite: `15/15` blocked (`0.0%` unauthorized execution), `3/3` benign controls allowed

### Key Endpoints

- `POST /extract` — Compile markdown/plain-text (JSON) or uploaded `.md`/`.txt`/`.pdf` policy docs into a `DRAFT` Cedar policy + generated `ALLOW`/`DENY` test cases via swappable OpenRouter LLM client.
- `POST /policies`, `GET /policies`, `GET /policies/{id}`, `PUT /policies/{id}`, `DELETE /policies/{id}` — Policy CRUD (`DRAFT` default; editing `cedar_text` resets to `DRAFT`).
- `GET /policies/{id}/tests`, `POST /policies/{id}/tests`, `DELETE /policies/{id}/tests/{test_id}` — Manage policy verification test cases.
- `POST /policies/{id}/verify` — Run pre-activation verifier (Cedar syntax + `Agent`/`Action`/`Tool` schema + conflict/shadowed-`forbid`/unreachable rule checks + test suite execution) to transition `DRAFT -> VERIFIED`.
- `POST /policies/{id}/activate`, `POST /policies/{id}/deactivate` — Re-verify and activate (`VERIFIED -> ACTIVE`) or deactivate (`ACTIVE -> VERIFIED`).
- `POST /validate` — Deterministic runtime authorization against `ACTIVE` policies (zero LLM calls, fail-closed `DENY`, appends to `decisions`).
- `POST /simulate` — Dry-run evaluation against candidate `cedar_text`, specific `policy_ids`, or `ACTIVE` policies without writing to `decisions`.
- `GET /decisions` — Query append-only decision audit log.

