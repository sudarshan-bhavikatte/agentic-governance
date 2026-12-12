from __future__ import annotations

import json
import math
import threading
import time
from dataclasses import dataclass, field
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
from typing import Any

import cedarpy

_CEDAR_INT_MIN = -(1 << 63)
_CEDAR_INT_MAX = (1 << 63) - 1
_CEDAR_DEC_MIN = Decimal("-922337203685477.5808")
_CEDAR_DEC_MAX = Decimal("922337203685477.5807")
_CEDAR_DEC_QUANT = Decimal("0.0001")
_EMPTY_POLICY_SET = cedarpy.PolicySet.from_json_str(
    json.dumps({"templates": {}, "staticPolicies": {}, "templateLinks": []})
)


@dataclass(frozen=True)
class EvaluationOutcome:
    verdict: str  # "ALLOW" | "DENY"
    allowed: bool
    matched_policy_ids: list[str]
    latency_ms: float
    errors: list[str] = field(default_factory=list)


def validate_cedar_syntax(cedar_text: str) -> list[str]:
    """Validate Cedar policy syntax and ensure at least one static policy exists."""
    if not isinstance(cedar_text, str) or not cedar_text.strip():
        return ["Policy cedar_text must be a non-empty string."]
    try:
        parsed = json.loads(cedarpy.policies_to_json_str(cedar_text))
    except Exception as exc:
        return [f"Cedar syntax error: {exc}"]

    static_policies = parsed.get("staticPolicies") or {}
    templates = parsed.get("templates") or {}
    errors: list[str] = []
    if templates:
        errors.append("Policy templates are not supported; use static permit/forbid policies.")
    if not static_policies:
        errors.append("Policy must contain at least one permit or forbid statement.")
    return errors


def compile_policy_set(policies: list[tuple[str, str]]) -> cedarpy.PolicySet:
    """Compile a list of (policy_id, cedar_text) pairs into a single Cedar PolicySet.

    Each statement is keyed by its DB policy_id (or '<policy_id>#<idx>' for multi-statement
    policies) so Cedar diagnostics map directly back to stored policy IDs.
    """
    if not policies:
        return _EMPTY_POLICY_SET

    merged_static: dict[str, Any] = {}
    for policy_id, cedar_text in policies:
        parsed = json.loads(cedarpy.policies_to_json_str(cedar_text))
        static_policies = parsed.get("staticPolicies") or {}
        if len(static_policies) == 1:
            stmt = next(iter(static_policies.values()))
            merged_static[policy_id] = stmt
        else:
            for idx, stmt in enumerate(static_policies.values()):
                merged_static[f"{policy_id}#{idx}"] = stmt

    payload = {"templates": {}, "staticPolicies": merged_static, "templateLinks": []}
    return cedarpy.PolicySet.from_json_str(json.dumps(payload))


def _normalize_value(value: Any, *, in_list: bool = False) -> Any:
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        if value < _CEDAR_INT_MIN or value > _CEDAR_INT_MAX:
            raise ValueError(f"Integer out of Cedar 64-bit range: {value}")
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError(f"Non-finite float not allowed in Cedar context: {value}")
        try:
            dec = Decimal(str(value)).quantize(_CEDAR_DEC_QUANT, rounding=ROUND_HALF_UP)
        except InvalidOperation as exc:
            raise ValueError(f"Invalid float for Cedar decimal: {value}") from exc
        if dec < _CEDAR_DEC_MIN or dec > _CEDAR_DEC_MAX:
            raise ValueError(f"Float out of Cedar decimal range: {value}")
        return {"__extn": {"fn": "decimal", "arg": format(dec, "f")}}
    if isinstance(value, str):
        return value
    if isinstance(value, list):
        return [_normalize_value(item, in_list=True) for item in value]
    if isinstance(value, dict):
        return normalize_context(value)
    if value is None:
        if in_list:
            raise ValueError("Null values are not allowed inside Cedar sets/lists.")
        return None
    raise ValueError(f"Unsupported Cedar context value type: {type(value).__name__}")


def normalize_context(context: dict[str, Any]) -> dict[str, Any]:
    """Normalize MCP tool arguments into Cedar-compatible context values.

    - bool -> bool
    - int -> Cedar long (64-bit checked)
    - float -> Cedar decimal extension (4 decimal places)
    - str -> str
    - dict / list -> recursively normalized (None keys omitted from dicts)
    """
    if not isinstance(context, dict):
        raise ValueError("Context must be a JSON object.")
    normalized: dict[str, Any] = {}
    for key, val in context.items():
        if not isinstance(key, str):
            raise ValueError("Context keys must be strings.")
        if val is None:
            continue
        normalized[key] = _normalize_value(val)
    return normalized


def _extract_policy_ids(reasons: list[str]) -> list[str]:
    seen: set[str] = set()
    ordered: list[str] = []
    for reason in reasons:
        base_id = reason.split("#", 1)[0]
        if base_id not in seen:
            seen.add(base_id)
            ordered.append(base_id)
    return ordered


def evaluate_policy_set(
    policy_set: cedarpy.PolicySet,
    *,
    principal: str,
    action: str,
    resource: str,
    context: dict[str, Any],
) -> EvaluationOutcome:
    """Deterministically evaluate a request against a compiled Cedar PolicySet.

    Fail-closed: any input normalization error, Cedar exception, or Cedar evaluation error
    returns DENY.
    """
    start = time.perf_counter()
    try:
        for field_name, val in (("principal", principal), ("action", action), ("resource", resource)):
            if not isinstance(val, str) or not val.strip():
                raise ValueError(f"Field '{field_name}' must be a non-empty Cedar entity string.")

        norm_ctx = normalize_context(context)
        request = {
            "principal": principal,
            "action": action,
            "resource": resource,
            "context": norm_ctx,
        }
        result = cedarpy.is_authorized(request, policy_set, [])
        elapsed_ms = (time.perf_counter() - start) * 1000.0

        errors = list(result.diagnostics.errors)
        matched = _extract_policy_ids(list(result.diagnostics.reasons))

        # Hard rule: fail closed on any Cedar evaluation error.
        if errors:
            return EvaluationOutcome(
                verdict="DENY",
                allowed=False,
                matched_policy_ids=matched,
                latency_ms=elapsed_ms,
                errors=errors,
            )

        allowed = bool(result.allowed)
        return EvaluationOutcome(
            verdict="ALLOW" if allowed else "DENY",
            allowed=allowed,
            matched_policy_ids=matched,
            latency_ms=elapsed_ms,
            errors=[],
        )
    except Exception as exc:
        elapsed_ms = (time.perf_counter() - start) * 1000.0
        return EvaluationOutcome(
            verdict="DENY",
            allowed=False,
            matched_policy_ids=[],
            latency_ms=elapsed_ms,
            errors=[str(exc)],
        )


class ActivePolicyCache:
    """Thread-safe cache for the compiled ACTIVE Cedar PolicySet."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._policy_set: cedarpy.PolicySet | None = None

    def invalidate(self) -> None:
        with self._lock:
            self._policy_set = None

    def get_or_compile(self, loader: Any) -> cedarpy.PolicySet:
        with self._lock:
            if self._policy_set is None:
                active = loader()
                pairs = [(p["id"], p["cedar_text"]) for p in active]
                self._policy_set = compile_policy_set(pairs)
            return self._policy_set
