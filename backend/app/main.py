from __future__ import annotations

import asyncio
import json
import os
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import httpx
from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import ValidationError
from starlette.datastructures import UploadFile

from app.db import Database
from app.engine import (
    ActivePolicyCache,
    EvaluationOutcome,
    compile_policy_set,
    evaluate_policy_set,
)
from app.extractor import (
    ExtractorClient,
    default_extractor_from_env,
    extract_text_from_pdf,
)
from app.models import (
    DecisionMode,
    DecisionRecord,
    ExtractRequest,
    ExtractResponse,
    PolicyCreate,
    PolicyResponse,
    PolicyStatus,
    PolicyTestCreate,
    PolicyTestResponse,
    PolicyUpdate,
    SimulateRequest,
    SimulateResponse,
    SymbolRegistry,
    ValidateResponse,
    Verdict,
    VerifyResponse,
)
from app.verifier import verify_policy_candidate


MAX_UPLOAD_BYTES = 5 * 1024 * 1024  # 5 MiB


async def _read_extract_input(request: Request) -> tuple[str | None, str, SymbolRegistry | None]:
    """Read policy document text and optional symbol_registry from JSON or multipart upload."""
    content_type = (request.headers.get("content-type") or "").lower()
    if content_type.startswith("multipart/form-data"):
        form = await request.form()
        raw_name = form.get("name")
        name = raw_name.strip() if isinstance(raw_name, str) and raw_name.strip() else None
        symbol_registry: SymbolRegistry | None = None
        raw_reg = form.get("symbol_registry")
        if isinstance(raw_reg, str) and raw_reg.strip():
            try:
                symbol_registry = SymbolRegistry.model_validate(json.loads(raw_reg))
            except (ValueError, ValidationError) as exc:
                raise HTTPException(
                    status_code=422, detail=f"Invalid symbol_registry JSON: {exc}"
                ) from exc
        upload = form.get("file")
        if isinstance(upload, UploadFile):
            raw_bytes = await upload.read(MAX_UPLOAD_BYTES + 1)
            if len(raw_bytes) > MAX_UPLOAD_BYTES:
                raise HTTPException(status_code=413, detail="Uploaded policy document exceeds 5 MiB limit.")
            filename = (upload.filename or "").lower()
            is_pdf = filename.endswith(".pdf") or (upload.content_type or "").lower() == "application/pdf"
            if is_pdf:
                try:
                    return name, await asyncio.to_thread(extract_text_from_pdf, raw_bytes), symbol_registry
                except ValueError as exc:
                    raise HTTPException(status_code=422, detail=str(exc)) from exc
            try:
                text = raw_bytes.decode("utf-8").strip()
            except UnicodeDecodeError as exc:
                raise HTTPException(status_code=422, detail="Uploaded file must be UTF-8 text or PDF.") from exc
            if not text:
                raise HTTPException(status_code=422, detail="Uploaded policy document is empty.")
            return name, text, symbol_registry
        raw_doc = form.get("document_text")
        if isinstance(raw_doc, str) and raw_doc.strip():
            return name, raw_doc.strip(), symbol_registry
        raise HTTPException(status_code=422, detail="Provide 'file' or 'document_text' in multipart form.")

    try:
        body = await request.json()
        parsed = ExtractRequest.model_validate(body)
    except (ValueError, ValidationError) as exc:
        raise HTTPException(status_code=422, detail=f"Invalid extract request: {exc}") from exc
    return parsed.name, parsed.document_text.strip(), parsed.symbol_registry


def create_app(
    db_path: str | Path | None = None,
    extractor: ExtractorClient | None = None,
) -> FastAPI:
    resolved_db = db_path if db_path is not None else os.environ.get("AG_DB_PATH", "./governance.db")
    db = Database(resolved_db)
    cache = ActivePolicyCache()
    resolved_extractor = extractor if extractor is not None else default_extractor_from_env()

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        yield
        db.close()

    app = FastAPI(
        title="Agentic Governance Policy & Decision API",
        version="0.1.0",
        lifespan=lifespan,
    )
    cors_origins = [
        o.strip()
        for o in os.environ.get("AG_CORS_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173").split(",")
        if o.strip()
    ]
    app.add_middleware(
        CORSMiddleware,
        allow_origins=cors_origins,
        allow_methods=["*"],
        allow_headers=["*"],
    )
    app.state.db = db
    app.state.cache = cache
    app.state.extractor = resolved_extractor

    def _require_policy(policy_id: str) -> dict[str, Any]:
        policy = db.get_policy(policy_id)
        if policy is None:
            raise HTTPException(status_code=404, detail="Policy not found.")
        return policy

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    # --- Policy Extraction (Plain-English / PDF -> DRAFT Cedar + Tests) ---

    @app.post("/extract", response_model=ExtractResponse, status_code=201)
    async def extract_policy(request: Request) -> dict[str, Any]:
        active_extractor: ExtractorClient | None = app.state.extractor
        if active_extractor is None:
            raise HTTPException(
                status_code=503,
                detail="LLM extractor is not configured. Set OPENROUTER_API_KEY.",
            )

        name, document_text, symbol_registry = await _read_extract_input(request)
        try:
            if symbol_registry is not None:
                extracted = await asyncio.to_thread(
                    active_extractor.extract, document_text, name, symbol_registry
                )
            else:
                extracted = await asyncio.to_thread(active_extractor.extract, document_text, name)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        except httpx.HTTPError as exc:
            raise HTTPException(status_code=502, detail=f"Extractor upstream error: {exc}") from exc

        policy, tests = db.create_policy_with_tests(
            name=extracted.name,
            cedar_text=extracted.cedar_text,
            source_doc=document_text,
            tests=[t.model_dump() for t in extracted.tests],
        )
        return {"policy": policy, "tests": tests, "concept_map": extracted.concept_map}

    # --- Policy CRUD & Lifecycle ---

    @app.post("/policies", response_model=PolicyResponse, status_code=201)
    def create_policy(payload: PolicyCreate) -> dict[str, Any]:
        return db.create_policy(
            name=payload.name,
            cedar_text=payload.cedar_text,
            source_doc=payload.source_doc,
        )

    @app.get("/policies", response_model=list[PolicyResponse])
    def list_policies(status: PolicyStatus | None = None) -> list[dict[str, Any]]:
        return db.list_policies(status=status)

    @app.get("/policies/{policy_id}", response_model=PolicyResponse)
    def get_policy(policy_id: str) -> dict[str, Any]:
        return _require_policy(policy_id)

    @app.put("/policies/{policy_id}", response_model=PolicyResponse)
    def update_policy(policy_id: str, payload: PolicyUpdate) -> dict[str, Any]:
        result = db.update_policy(
            policy_id,
            name=payload.name,
            source_doc=payload.source_doc,
            cedar_text=payload.cedar_text,
        )
        if result is None:
            raise HTTPException(status_code=404, detail="Policy not found.")
        updated, invalidated = result
        if invalidated:
            cache.invalidate()
        return updated

    @app.delete("/policies/{policy_id}", status_code=204)
    def delete_policy(policy_id: str) -> None:
        existed, was_active = db.delete_policy(policy_id)
        if not existed:
            raise HTTPException(status_code=404, detail="Policy not found.")
        if was_active:
            cache.invalidate()

    # --- Policy Tests ---

    @app.get("/policies/{policy_id}/tests", response_model=list[PolicyTestResponse])
    def list_policy_tests(policy_id: str) -> list[dict[str, Any]]:
        _require_policy(policy_id)
        return db.list_policy_tests(policy_id)

    @app.post("/policies/{policy_id}/tests", response_model=PolicyTestResponse, status_code=201)
    def add_policy_test(policy_id: str, payload: PolicyTestCreate) -> dict[str, Any]:
        created = db.create_policy_test(
            policy_id,
            description=payload.description,
            principal=payload.principal,
            action=payload.action,
            resource=payload.resource,
            context=payload.context,
            expected_verdict=payload.expected_verdict,
        )
        if created is None:
            raise HTTPException(status_code=404, detail="Policy not found.")
        return created

    @app.delete("/policies/{policy_id}/tests/{test_id}", status_code=204)
    def delete_policy_test(policy_id: str, test_id: str) -> None:
        _require_policy(policy_id)
        if not db.delete_policy_test(policy_id, test_id):
            raise HTTPException(status_code=404, detail="Policy test not found.")

    # --- Pre-Activation Verification & Activation ---

    @app.post("/policies/{policy_id}/verify", response_model=VerifyResponse)
    def verify_policy(policy_id: str) -> Any:
        policy = _require_policy(policy_id)
        tests = db.list_policy_tests(policy_id)
        active_policies = db.list_active_policy_sources()
        report = verify_policy_candidate(
            policy_id=policy_id,
            cedar_text=policy["cedar_text"],
            tests=tests,
            active_policies=active_policies,
        )

        status = policy["status"]
        if report.verified:
            try:
                updated = db.mark_verified_if_unchanged(policy_id, policy["cedar_text"])
            except ValueError as exc:
                raise HTTPException(status_code=409, detail=str(exc)) from exc
            if updated is None:
                raise HTTPException(status_code=404, detail="Policy not found.")
            status = updated["status"]

        response = VerifyResponse(
            policy_id=policy_id,
            verified=report.verified,
            status=status,
            errors=report.errors,
            conflicts=report.conflicts,
            tests_run=len(report.test_results),
            tests_passed=sum(1 for t in report.test_results if t.passed),
            test_results=report.test_results,
        )
        if not report.verified:
            return JSONResponse(status_code=422, content=response.model_dump())
        return response

    @app.post("/policies/{policy_id}/activate", response_model=PolicyResponse)
    def activate_policy(policy_id: str) -> dict[str, Any]:
        policy = _require_policy(policy_id)
        if policy["status"] == "DRAFT":
            raise HTTPException(
                status_code=409,
                detail="Policy must be VERIFIED before activation. Call /verify first.",
            )
        if policy["status"] == "ACTIVE":
            return policy

        # Re-check verifier gate against current tests and ACTIVE policies before activating.
        report = verify_policy_candidate(
            policy_id=policy_id,
            cedar_text=policy["cedar_text"],
            tests=db.list_policy_tests(policy_id),
            active_policies=db.list_active_policy_sources(),
        )
        if not report.verified:
            raise HTTPException(
                status_code=422,
                detail={
                    "message": "Pre-activation verification failed.",
                    "errors": report.errors,
                    "conflicts": report.conflicts,
                },
            )

        try:
            result = db.activate_policy(policy_id, expected_cedar_text=policy["cedar_text"])
        except ValueError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        if result is None:
            raise HTTPException(status_code=404, detail="Policy not found.")
        updated, changed = result
        if changed:
            cache.invalidate()
        return updated

    @app.post("/policies/{policy_id}/deactivate", response_model=PolicyResponse)
    def deactivate_policy(policy_id: str) -> dict[str, Any]:
        result = db.deactivate_policy(policy_id)
        if result is None:
            raise HTTPException(status_code=404, detail="Policy not found.")
        updated, changed = result
        if changed:
            cache.invalidate()
        return updated

    # --- Runtime Decision Hot Path (Deterministic, Zero LLM, Fail-Closed) ---

    @app.post("/validate", response_model=ValidateResponse)
    async def validate_call(request: Request) -> ValidateResponse:
        start = time.perf_counter()
        principal: Any = "UNKNOWN"
        tool: Any = "UNKNOWN"
        arguments: Any = {}
        mode: DecisionMode = "enforce"
        outcome: EvaluationOutcome | None = None

        try:
            body = await request.json()
        except Exception:
            outcome = EvaluationOutcome.deny(
                (time.perf_counter() - start) * 1000.0,
                ["Malformed JSON payload."],
            )
            body = None

        if outcome is None and not isinstance(body, dict):
            arguments = {"raw": body}
            outcome = EvaluationOutcome.deny(
                (time.perf_counter() - start) * 1000.0,
                ["Request payload must be a JSON object."],
            )

        if outcome is None:
            principal = body.get("principal")
            tool = body.get("action")
            arguments = body.get("context", {})
            raw_mode = body.get("mode", "enforce")
            if raw_mode not in ("enforce", "shadow"):
                outcome = EvaluationOutcome.deny(
                    (time.perf_counter() - start) * 1000.0,
                    ["Invalid mode; expected 'enforce' or 'shadow'."],
                )
            else:
                mode = raw_mode
                try:
                    policy_set = cache.get_or_compile(db.list_active_policy_sources)
                    outcome = evaluate_policy_set(
                        policy_set,
                        principal=principal,
                        action=tool,
                        resource=body.get("resource"),
                        context=arguments,
                    )
                except Exception as exc:
                    outcome = EvaluationOutcome.deny(
                        (time.perf_counter() - start) * 1000.0,
                        [f"Engine error: {exc}"],
                    )

        rec = db.append_decision(
            principal=str(principal or "UNKNOWN"),
            tool=str(tool or "UNKNOWN"),
            arguments=arguments,
            verdict=outcome.verdict,
            matched_policy_ids=outcome.matched_policy_ids,
            latency_ms=outcome.latency_ms,
            mode=mode,
            explanation=outcome.explanation,
        )
        return ValidateResponse(
            decision_id=rec["id"],
            verdict=outcome.verdict,
            allowed=outcome.allowed,
            matched_policy_ids=outcome.matched_policy_ids,
            latency_ms=rec["latency_ms"],
            mode=mode,
            errors=outcome.errors,
            explanation=outcome.explanation,
        )

    # --- Dry-run Simulation (Never writes to decisions) ---

    @app.post("/simulate", response_model=SimulateResponse)
    def simulate_call(payload: SimulateRequest) -> SimulateResponse:
        if payload.cedar_text is not None and payload.policy_ids is not None:
            raise HTTPException(
                status_code=400,
                detail="Provide either 'cedar_text' or 'policy_ids', not both.",
            )

        try:
            if payload.cedar_text is not None:
                policy_set = compile_policy_set([("candidate", payload.cedar_text)])
            elif payload.policy_ids is not None:
                selected = db.get_policies_by_ids(payload.policy_ids)
                found_ids = {p["id"] for p in selected}
                missing = [pid for pid in payload.policy_ids if pid not in found_ids]
                if missing:
                    raise HTTPException(
                        status_code=404,
                        detail=f"Policies not found: {', '.join(missing)}",
                    )
                policy_set = compile_policy_set([(p["id"], p["cedar_text"]) for p in selected])
            else:
                policy_set = cache.get_or_compile(db.list_active_policy_sources)
        except HTTPException:
            raise
        except Exception as exc:
            return SimulateResponse(
                verdict="DENY",
                allowed=False,
                matched_policy_ids=[],
                latency_ms=0.0,
                errors=[str(exc)],
                explanation=f"Denied (fail-closed): {exc}",
            )

        outcome = evaluate_policy_set(
            policy_set,
            principal=payload.principal,
            action=payload.action,
            resource=payload.resource,
            context=payload.context,
        )
        return SimulateResponse(
            verdict=outcome.verdict,
            allowed=outcome.allowed,
            matched_policy_ids=outcome.matched_policy_ids,
            latency_ms=round(outcome.latency_ms, 4),
            errors=outcome.errors,
            explanation=outcome.explanation,
        )

    # --- Append-only Audit Log Query ---

    @app.get("/decisions", response_model=list[DecisionRecord])
    def list_decisions(
        verdict: Verdict | None = None,
        principal: str | None = None,
        tool: str | None = None,
        mode: DecisionMode | None = None,
        limit: int = Query(default=100, ge=1, le=1000),
        offset: int = Query(default=0, ge=0),
    ) -> list[dict[str, Any]]:
        return db.list_decisions(
            verdict=verdict,
            principal=principal,
            tool=tool,
            mode=mode,
            limit=limit,
            offset=offset,
        )

    return app
