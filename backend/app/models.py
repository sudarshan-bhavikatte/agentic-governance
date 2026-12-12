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


class PolicyTestCreate(BaseModel):
    description: str = ""
    principal: str = Field(..., min_length=1)
    action: str = Field(..., min_length=1)
    resource: str = Field(..., min_length=1)
    context: dict[str, Any] = Field(default_factory=dict)
    expected_verdict: Verdict


class PolicyTestResponse(BaseModel):
    id: str
    policy_id: str
    description: str
    principal: str
    action: str
    resource: str
    context: dict[str, Any]
    expected_verdict: Verdict


class TestExecutionResult(BaseModel):
    test_id: str
    description: str
    expected_verdict: Verdict
    actual_verdict: Verdict
    passed: bool
    matched_policy_ids: list[str] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)


class VerifyResponse(BaseModel):
    policy_id: str
    verified: bool
    status: PolicyStatus
    errors: list[str] = Field(default_factory=list)
    conflicts: list[str] = Field(default_factory=list)
    tests_run: int = 0
    tests_passed: int = 0
    test_results: list[TestExecutionResult] = Field(default_factory=list)


class SymbolRegistry(BaseModel):
    principals: list[str] = Field(default_factory=list)
    actions: list[str] = Field(default_factory=list)
    resources: list[str] = Field(default_factory=list)
    attributes: list[str] = Field(default_factory=list)


class ExtractRequest(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=200)
    document_text: str = Field(..., min_length=1)
    symbol_registry: SymbolRegistry | None = None


class ExtractResponse(BaseModel):
    policy: PolicyResponse
    tests: list[PolicyTestResponse]
    concept_map: dict[str, str] = Field(default_factory=dict)


class ValidateResponse(BaseModel):
    decision_id: str
    verdict: Verdict
    allowed: bool
    matched_policy_ids: list[str] = Field(default_factory=list)
    latency_ms: float
    mode: DecisionMode = "enforce"
    errors: list[str] = Field(default_factory=list)
    explanation: str = ""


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
    explanation: str = ""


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
    explanation: str = ""
