from typing import Any, Literal

from pydantic import BaseModel, Field

PolicyStatus = Literal["DRAFT", "VERIFIED", "ACTIVE"]
Verdict = Literal["ALLOW", "DENY"]
DecisionMode = Literal["enforce", "shadow"]


class PolicyCreate(BaseModel):
    name: str = Field(..., min_length=1, max_length=200)
    source_doc: str = ""
    cedar_text: str = Field(..., min_length=1)


class PolicyUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=200)
    source_doc: str | None = None
    cedar_text: str | None = Field(default=None, min_length=1)


class PolicyResponse(BaseModel):
    id: str
    name: str
    source_doc: str
    cedar_text: str
    status: PolicyStatus
    created_at: str
    updated_at: str
    activated_at: str | None = None


class VerifyResponse(BaseModel):
    policy_id: str
    verified: bool
    status: PolicyStatus
    errors: list[str] = Field(default_factory=list)


class ValidateResponse(BaseModel):
    decision_id: str | None = None
    verdict: Verdict
    allowed: bool
    matched_policy_ids: list[str] = Field(default_factory=list)
    latency_ms: float
    mode: DecisionMode = "enforce"
    errors: list[str] = Field(default_factory=list)


class SimulateRequest(BaseModel):
    principal: str
    action: str
    resource: str
    context: dict[str, Any] = Field(default_factory=dict)
    policy_ids: list[str] | None = None
    cedar_text: str | None = None


class SimulateResponse(BaseModel):
    verdict: Verdict
    allowed: bool
    matched_policy_ids: list[str] = Field(default_factory=list)
    latency_ms: float
    errors: list[str] = Field(default_factory=list)


class DecisionRecord(BaseModel):
    id: str
    timestamp: str
    principal: str
    tool: str
    arguments: dict[str, Any]
    verdict: Verdict
    matched_policy_ids: list[str]
    latency_ms: float
    mode: DecisionMode
