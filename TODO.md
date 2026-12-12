# TODO

## Phase 3 — LLM Extraction & Pre-Activation Verification (`backend/`)
- [ ] Implement `POST /extract` using swappable OpenRouter client to generate draft Cedar + `policy_tests`.
- [ ] Expand `POST /policies/{id}/verify` to execute `policy_tests` and detect shadowed `forbid` / rule conflicts.
- [ ] Add offline tests with fake LLM client.

## Phase 4 — Minimal Studio UI & Benchmarks (`studio/`, `benchmarks/`)
- [ ] Build 3-view React + Vite + Tailwind UI (Policies, Simulator, Audit Log).
- [ ] Build `benchmarks/latency.py` and `benchmarks/adversarial_eval.py`.
