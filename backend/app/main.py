from __future__ import annotations

import os
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import JSONResponse

from app.db import Database
from app.engine import (
    ActivePolicyCache,
    compile_policy_set,
    evaluate_policy_set,
    validate_cedar_syntax,
)
from app.models import (
    DecisionMode,
    DecisionRecord,
    PolicyCreate,
    PolicyResponse,
    PolicyStatus,
    PolicyUpdate,
    SimulateRequest,
    SimulateResponse,
    ValidateResponse,
    Verdict,
    VerifyResponse,
)


def create_app(db_path: str | Path | None = None) -> FastAPI:
    resolved_db = db_path if db_path is not None else os.environ.get("AG_DB_PATH", "./governance.db")
    db = Database(resolved_db)
    cache = ActivePolicyCache()

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        yield
        db.close()

    app = FastAPI(
        title="Agentic Governance Policy & Decision API",
        version="0.1.0",
        lifespan=lifespan,
    )
    app.state.db = db
    app.state.cache = cache

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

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
        policy = db.get_policy(policy_id)
        if policy is None:
            raise HTTPException(status_code=404, detail="Policy not found.")
        return policy

    @app.put("/policies/{policy_id}", response_model=PolicyResponse)
    def update_policy(policy_id: str, payload: PolicyUpdate) -> dict[str, Any]:
        before = db.get_policy(policy_id)
        if before is None:
            raise HTTPException(status_code=404, detail="Policy not found.")
        updated = db.update_policy(
            policy_id,
            name=payload.name,
            source_doc=payload.source_doc,
            cedar_text=payload.cedar_text,
        )
        if before["status"] == "ACTIVE" and updated and updated["status"] != "ACTIVE":
            cache.invalidate()
        return updated  # type: ignore[return-value]

    @app.delete("/policies/{policy_id}", status_code=204)
    def delete_policy(policy_id: str) -> None:
        before = db.get_policy(policy_id)
        if before is None:
            raise HTTPException(status_code=404, detail="Policy not found.")
        db.delete_policy(policy_id)
        if before["status"] == "ACTIVE":
            cache.invalidate()

    @app.post("/policies/{policy_id}/verify", response_model=VerifyResponse)
    def verify_policy(policy_id: str) -> Any:
        policy = db.get_policy(policy_id)
        if policy is None:
            raise HTTPException(status_code=404, detail="Policy not found.")

        errors = validate_cedar_syntax(policy["cedar_text"])
        if errors:
            return JSONResponse(
                status_code=422,
                content=VerifyResponse(
                    policy_id=policy_id,
                    verified=False,
                    status=policy["status"],
                    errors=errors,
                ).model_dump(),
            )

        new_status = policy["status"]
        if policy["status"] == "DRAFT":
            updated = db.set_policy_status(policy_id, "VERIFIED")
            new_status = updated["status"]  # type: ignore[index]

        return VerifyResponse(
            policy_id=policy_id,
            verified=True,
            status=new_status,
            errors=[],
        )

    @app.post("/policies/{policy_id}/activate", response_model=PolicyResponse)
    def activate_policy(policy_id: str) -> dict[str, Any]:
        policy = db.get_policy(policy_id)
        if policy is None:
            raise HTTPException(status_code=404, detail="Policy not found.")
        if policy["status"] == "DRAFT":
            raise HTTPException(
                status_code=409,
                detail="Policy must be VERIFIED before activation. Call /verify first.",
            )
        if policy["status"] == "ACTIVE":
            return policy
        updated = db.set_policy_status(policy_id, "ACTIVE")
        cache.invalidate()
        return updated  # type: ignore[return-value]

    @app.post("/policies/{policy_id}/deactivate", response_model=PolicyResponse)
    def deactivate_policy(policy_id: str) -> dict[str, Any]:
        policy = db.get_policy(policy_id)
        if policy is None:
            raise HTTPException(status_code=404, detail="Policy not found.")
        if policy["status"] != "ACTIVE":
            return policy
        updated = db.set_policy_status(policy_id, "VERIFIED")
        cache.invalidate()
        return updated  # type: ignore[return-value]

    # --- Runtime Decision Hot Path (Deterministic, Zero LLM, Fail-Closed) ---

    @app.post("/validate", response_model=ValidateResponse)
    async def validate_call(request: Request) -> ValidateResponse:
        start = time.perf_counter()
        principal = ""
        action = ""
        resource = ""
        context: Any = {}
        mode: DecisionMode = "enforce"

        try:
            body = await request.json()
        except Exception:
            elapsed_ms = (time.perf_counter() - start) * 1000.0
            rec = db.append_decision(
                principal="UNKNOWN",
                tool="UNKNOWN",
                arguments={},
                verdict="DENY",
                matched_policy_ids=[],
                latency_ms=elapsed_ms,
                mode="enforce",
            )
            return ValidateResponse(
                decision_id=rec["id"],
                verdict="DENY",
                allowed=False,
                matched_policy_ids=[],
                latency_ms=rec["latency_ms"],
                mode="enforce",
                errors=["Malformed JSON payload."],
            )

        if not isinstance(body, dict):
            elapsed_ms = (time.perf_counter() - start) * 1000.0
            rec = db.append_decision(
                principal="UNKNOWN",
                tool="UNKNOWN",
                arguments={"raw": body},
                verdict="DENY",
                matched_policy_ids=[],
                latency_ms=elapsed_ms,
                mode="enforce",
            )
            return ValidateResponse(
                decision_id=rec["id"],
                verdict="DENY",
                allowed=False,
                matched_policy_ids=[],
                latency_ms=elapsed_ms,
                mode="enforce",
                errors=["Request payload must be a JSON object."],
            )

        raw_mode = body.get("mode", "enforce")
        if raw_mode not in ("enforce", "shadow"):
            elapsed_ms = (time.perf_counter() - start) * 1000.0
            rec = db.append_decision(
                principal=str(body.get("principal", "UNKNOWN")),
                tool=str(body.get("action", "UNKNOWN")),
                arguments=body.get("context", {}),
                verdict="DENY",
                matched_policy_ids=[],
                latency_ms=elapsed_ms,
                mode="enforce",
            )
            return ValidateResponse(
                decision_id=rec["id"],
                verdict="DENY",
                allowed=False,
                matched_policy_ids=[],
                latency_ms=elapsed_ms,
                mode="enforce",
                errors=["Invalid mode; expected 'enforce' or 'shadow'."],
            )
        mode = raw_mode

        principal = body.get("principal")
        action = body.get("action")
        resource = body.get("resource")
        context = body.get("context", {})

        try:
            policy_set = cache.get_or_compile(lambda: db.list_policies(status="ACTIVE"))
            outcome = evaluate_policy_set(
                policy_set,
                principal=principal,  # type: ignore[arg-type]
                action=action,  # type: ignore[arg-type]
                resource=resource,  # type: ignore[arg-type]
                context=context,
            )
        except Exception as exc:
            elapsed_ms = (time.perf_counter() - start) * 1000.0
            rec = db.append_decision(
                principal=str(principal or "UNKNOWN"),
                tool=str(action or "UNKNOWN"),
                arguments=context,
                verdict="DENY",
                matched_policy_ids=[],
                latency_ms=elapsed_ms,
                mode=mode,
            )
            return ValidateResponse(
                decision_id=rec["id"],
                verdict="DENY",
                allowed=False,
                matched_policy_ids=[],
                latency_ms=rec["latency_ms"],
                mode=mode,
                errors=[f"Engine error: {exc}"],
            )

        rec = db.append_decision(
            principal=str(principal or "UNKNOWN"),
            tool=str(action or "UNKNOWN"),
            arguments=context,
            verdict=outcome.verdict,
            matched_policy_ids=outcome.matched_policy_ids,
            latency_ms=outcome.latency_ms,
            mode=mode,
        )
        return ValidateResponse(
            decision_id=rec["id"],
            verdict=outcome.verdict,  # type: ignore[arg-type]
            allowed=outcome.allowed,
            matched_policy_ids=outcome.matched_policy_ids,
            latency_ms=rec["latency_ms"],
            mode=mode,
            errors=outcome.errors,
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
                syntax_errors = validate_cedar_syntax(payload.cedar_text)
                if syntax_errors:
                    return SimulateResponse(
                        verdict="DENY",
                        allowed=False,
                        matched_policy_ids=[],
                        latency_ms=0.0,
                        errors=syntax_errors,
                    )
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
                policy_set = cache.get_or_compile(lambda: db.list_policies(status="ACTIVE"))
        except HTTPException:
            raise
        except Exception as exc:
            return SimulateResponse(
                verdict="DENY",
                allowed=False,
                matched_policy_ids=[],
                latency_ms=0.0,
                errors=[str(exc)],
            )

        outcome = evaluate_policy_set(
            policy_set,
            principal=payload.principal,
            action=payload.action,
            resource=payload.resource,
            context=payload.context,
        )
        return SimulateResponse(
            verdict=outcome.verdict,  # type: ignore[arg-type]
            allowed=outcome.allowed,
            matched_policy_ids=outcome.matched_policy_ids,
            latency_ms=round(outcome.latency_ms, 4),
            errors=outcome.errors,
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

