from __future__ import annotations

import json
import math
import re
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
from typing import Any, Literal

import cedarpy

Verdict = Literal["ALLOW", "DENY"]

_CEDAR_INT_MIN = -(1 << 63)
_CEDAR_INT_MAX = (1 << 63) - 1
_CEDAR_DEC_MIN = Decimal("-922337203685477.5808")
_CEDAR_DEC_MAX = Decimal("922337203685477.5807")
_CEDAR_DEC_QUANT = Decimal("0.0001")
_DECIMAL_OPS = frozenset({"lessThan", "lessThanOrEqual", "greaterThan", "greaterThanOrEqual"})
_DECIMAL_OP_SYMBOLS: dict[str, str] = {
    "lessThan": "<",
    "lessThanOrEqual": "<=",
    "greaterThan": ">",
    "greaterThanOrEqual": ">=",
}
_FORBIDDEN_CONTEXT_KEYS = frozenset({"__proto__", "constructor", "prototype"})
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")
_EMPTY_POLICY_SET = cedarpy.PolicySet.from_json_str(
    json.dumps({"templates": {}, "staticPolicies": {}, "templateLinks": []})
)


@dataclass(frozen=True)
class StatementSummary:
    key: str
    policy_id: str
    effect: str
    principal: dict[str, Any]
    action: dict[str, Any]
    resource: dict[str, Any]
    conditions_text: str
    referenced_attrs: tuple[str, ...]


@dataclass(frozen=True)
class CompiledPolicySet:
    policy_set: cedarpy.PolicySet
    decimal_attrs: frozenset[str] = frozenset()
    datetime_attrs: frozenset[str] = frozenset()
    statements: dict[str, StatementSummary] = field(default_factory=dict)


_EMPTY_COMPILED = CompiledPolicySet(policy_set=_EMPTY_POLICY_SET)


@dataclass(frozen=True)
class EvaluationOutcome:
    verdict: Verdict
    allowed: bool
    matched_policy_ids: list[str]
    latency_ms: float
    errors: list[str] = field(default_factory=list)
    explanation: str = ""

    @classmethod
    def deny(
        cls,
        latency_ms: float,
        errors: list[str],
        matched_policy_ids: list[str] | None = None,
        explanation: str = "",
    ) -> EvaluationOutcome:
        resolved_explanation = explanation or (
            f"Denied (fail-closed): {'; '.join(errors)}" if errors else "Denied."
        )
        return cls(
            verdict="DENY",
            allowed=False,
            matched_policy_ids=matched_policy_ids or [],
            latency_ms=latency_ms,
            errors=errors,
            explanation=resolved_explanation,
        )


def parse_static_policies(cedar_text: str) -> dict[str, Any]:
    """Parse Cedar policy text and enforce static-only, non-empty statements."""
    if not isinstance(cedar_text, str) or not cedar_text.strip():
        raise ValueError("Policy cedar_text must be a non-empty string.")
    try:
        parsed = json.loads(cedarpy.policies_to_json_str(cedar_text))
    except Exception as exc:
        raise ValueError(f"Cedar syntax error: {exc}") from exc

    if parsed.get("templates"):
        raise ValueError("Policy templates are not supported; use static permit/forbid policies.")
    static_policies = parsed.get("staticPolicies") or {}
    if not static_policies:
        raise ValueError("Policy must contain at least one permit or forbid statement.")
    return static_policies


def _context_attr_name(node: Any) -> str | None:
    if isinstance(node, dict) and "." in node:
        dot = node["."]
        if isinstance(dot, dict) and dot.get("left") == {"Var": "context"} and isinstance(dot.get("attr"), str):
            return dot["attr"]
    return None


def _collect_typed_attrs(node: Any, decimal_out: set[str], datetime_out: set[str]) -> None:
    """Walk Cedar JSON AST to find context attributes compared as Cedar decimals or datetimes."""
    if isinstance(node, list):
        for item in node:
            _collect_typed_attrs(item, decimal_out, datetime_out)
        return
    if not isinstance(node, dict):
        return

    for op in _DECIMAL_OPS:
        if op in node and isinstance(node[op], list):
            for arg in node[op]:
                attr = _context_attr_name(arg)
                if attr:
                    decimal_out.add(attr)

    for cmp_op in ("==", "!=", "<", "<=", ">", ">="):
        if cmp_op in node and isinstance(node[cmp_op], dict):
            left = node[cmp_op].get("left")
            right = node[cmp_op].get("right")
            if isinstance(right, dict) and "decimal" in right:
                attr = _context_attr_name(left)
                if attr:
                    decimal_out.add(attr)
            if isinstance(left, dict) and "decimal" in left:
                attr = _context_attr_name(right)
                if attr:
                    decimal_out.add(attr)
            if isinstance(right, dict) and "datetime" in right:
                attr = _context_attr_name(left)
                if attr:
                    datetime_out.add(attr)
            if isinstance(left, dict) and "datetime" in left:
                attr = _context_attr_name(right)
                if attr:
                    datetime_out.add(attr)

    for val in node.values():
        _collect_typed_attrs(val, decimal_out, datetime_out)


def _render_ast_expr(node: Any, attrs_out: list[str]) -> str:
    """Deterministically render a Cedar JSON AST expression into concise plain text."""
    if not isinstance(node, dict):
        return str(node)
    if "Value" in node:
        val = node["Value"]
        if isinstance(val, bool):
            return "true" if val else "false"
        if isinstance(val, str):
            return json.dumps(val)
        return str(val)
    if "Var" in node:
        return str(node["Var"])
    if "." in node and isinstance(node["."], dict):
        dot = node["."]
        if dot.get("left") == {"Var": "context"} and isinstance(dot.get("attr"), str):
            attr = dot["attr"]
            if attr not in attrs_out:
                attrs_out.append(attr)
            return attr
        return f"{_render_ast_expr(dot.get('left'), attrs_out)}.{dot.get('attr')}"
    if "has" in node and isinstance(node["has"], dict):
        h = node["has"]
        if h.get("left") == {"Var": "context"} and isinstance(h.get("attr"), str):
            attr = h["attr"]
            if attr not in attrs_out:
                attrs_out.append(attr)
            return f"has({attr})"
        return f"has({_render_ast_expr(h.get('left'), attrs_out)}.{h.get('attr')})"
    if "decimal" in node and isinstance(node["decimal"], list) and node["decimal"]:
        first = node["decimal"][0]
        if isinstance(first, dict) and "Value" in first:
            return str(first["Value"])
    if "datetime" in node and isinstance(node["datetime"], list) and node["datetime"]:
        first = node["datetime"][0]
        if isinstance(first, dict) and "Value" in first:
            return str(first["Value"])
    if "!" in node and isinstance(node["!"], dict):
        return f"!({_render_ast_expr(node['!'].get('arg'), attrs_out)})"
    if "&&" in node and isinstance(node["&&"], dict):
        left = _render_ast_expr(node["&&"].get("left"), attrs_out)
        right = _render_ast_expr(node["&&"].get("right"), attrs_out)
        if left.startswith("has(") and left.endswith(")"):
            return right
        if right.startswith("has(") and right.endswith(")"):
            return left
        return f"{left} AND {right}"
    if "||" in node and isinstance(node["||"], dict):
        left = _render_ast_expr(node["||"].get("left"), attrs_out)
        right = _render_ast_expr(node["||"].get("right"), attrs_out)
        return f"({left} OR {right})"
    for op, sym in _DECIMAL_OP_SYMBOLS.items():
        if op in node and isinstance(node[op], list) and len(node[op]) == 2:
            left = _render_ast_expr(node[op][0], attrs_out)
            right = _render_ast_expr(node[op][1], attrs_out)
            return f"{left} {sym} {right}"
    for cmp_op in ("==", "!=", "<", "<=", ">", ">="):
        if cmp_op in node and isinstance(node[cmp_op], dict):
            left = _render_ast_expr(node[cmp_op].get("left"), attrs_out)
            right = _render_ast_expr(node[cmp_op].get("right"), attrs_out)
            return f"{left} {cmp_op} {right}"
    if "like" in node and isinstance(node["like"], dict):
        left = _render_ast_expr(node["like"].get("left"), attrs_out)
        pattern_parts = node["like"].get("pattern") or []
        pat = "".join(
            "*" if p == "Wildcard" else str(p.get("Literal", ""))
            for p in pattern_parts
            if p == "Wildcard" or isinstance(p, dict)
        )
        return f'{left} like "{pat}"'
    if "contains" in node and isinstance(node["contains"], dict):
        left = _render_ast_expr(node["contains"].get("left"), attrs_out)
        right = _render_ast_expr(node["contains"].get("right"), attrs_out)
        return f"{right} in {left}"
    if "Set" in node and isinstance(node["Set"], list):
        return "[" + ", ".join(_render_ast_expr(el, attrs_out) for el in node["Set"]) + "]"
    return json.dumps(node, sort_keys=True)


def _summarize_statement(key: str, policy_id: str, stmt: dict[str, Any]) -> StatementSummary:
    attrs: list[str] = []
    parts: list[str] = []
    for cond in stmt.get("conditions") or []:
        if not isinstance(cond, dict):
            continue
        rendered = _render_ast_expr(cond.get("body"), attrs)
        if cond.get("kind") == "unless":
            rendered = f"unless ({rendered})"
        parts.append(rendered)
    return StatementSummary(
        key=key,
        policy_id=policy_id,
        effect=str(stmt.get("effect", "")),
        principal=stmt.get("principal") or {},
        action=stmt.get("action") or {},
        resource=stmt.get("resource") or {},
        conditions_text=" AND ".join(parts),
        referenced_attrs=tuple(attrs),
    )


def _format_entity_uid(ent: dict[str, Any]) -> str:
    return f'{ent.get("type", "")}::"{ent.get("id", "")}"'


def _slot_matches_uid(slot: dict[str, Any], uid: str) -> bool:
    op = slot.get("op")
    if op == "All":
        return True
    if op == "==" and isinstance(slot.get("entity"), dict):
        return _format_entity_uid(slot["entity"]) == uid
    if op == "in":
        if isinstance(slot.get("entity"), dict):
            return _format_entity_uid(slot["entity"]) == uid
        if isinstance(slot.get("entities"), list):
            return any(
                isinstance(e, dict) and _format_entity_uid(e) == uid for e in slot["entities"]
            )
    return False


def _format_context_snapshot(attrs: tuple[str, ...], raw_context: Any) -> str:
    if not attrs or not isinstance(raw_context, dict):
        return ""
    pairs = [
        f"{a}={json.dumps(raw_context[a])}" if a in raw_context else f"{a}=<missing>"
        for a in attrs
    ]
    return ", ".join(pairs)


def _explain_denial(
    compiled: CompiledPolicySet,
    *,
    principal: str,
    action: str,
    resource: str,
    raw_context: Any,
    matched_reasons: list[str],
) -> str:
    """Deterministically back-translate a Cedar DENY verdict into a plain-language explanation."""
    if matched_reasons:
        details: list[str] = []
        for reason_key in matched_reasons:
            summary = compiled.statements.get(reason_key)
            if summary is None:
                details.append(f"forbid policy {reason_key}")
                continue
            ctx_snap = _format_context_snapshot(summary.referenced_attrs, raw_context)
            if summary.conditions_text and ctx_snap:
                details.append(
                    f"forbid policy {summary.policy_id} (when {summary.conditions_text}; got {ctx_snap})"
                )
            elif summary.conditions_text:
                details.append(f"forbid policy {summary.policy_id} (when {summary.conditions_text})")
            else:
                details.append(f"unconditional forbid policy {summary.policy_id}")
        return "Denied by " + "; ".join(details) + "."

    # Default-deny: find permit statements whose scope matched so we can cite the failed guard.
    scope_matched_permits = [
        s
        for s in compiled.statements.values()
        if s.effect == "permit"
        and _slot_matches_uid(s.principal, principal)
        and _slot_matches_uid(s.action, action)
        and _slot_matches_uid(s.resource, resource)
    ]
    if scope_matched_permits:
        clauses: list[str] = []
        for s in scope_matched_permits[:3]:
            ctx_snap = _format_context_snapshot(s.referenced_attrs, raw_context)
            if s.conditions_text and ctx_snap:
                clauses.append(
                    f"permit policy {s.policy_id} requires ({s.conditions_text}), got {ctx_snap}"
                )
            elif s.conditions_text:
                clauses.append(f"permit policy {s.policy_id} requires ({s.conditions_text})")
            else:
                clauses.append(f"permit policy {s.policy_id} did not match")
        return "Denied (default-deny): " + "; ".join(clauses) + "."

    return (
        f"Denied (default-deny): no active permit policy covers "
        f"principal {principal}, action {action}, resource {resource}."
    )


def compile_policy_set(policies: list[tuple[str, str]]) -> CompiledPolicySet:
    """Compile (policy_id, cedar_text) pairs into a single Cedar PolicySet.

    Each statement is keyed by its DB policy_id (or '<policy_id>#<idx>' for multi-statement
    policies) so Cedar diagnostics map directly back to stored policy IDs.
    """
    if not policies:
        return _EMPTY_COMPILED

    merged_static: dict[str, Any] = {}
    decimal_attrs: set[str] = set()
    datetime_attrs: set[str] = set()
    statements: dict[str, StatementSummary] = {}
    for policy_id, cedar_text in policies:
        static_policies = parse_static_policies(cedar_text)
        for stmt in static_policies.values():
            _collect_typed_attrs(stmt.get("conditions"), decimal_attrs, datetime_attrs)
        if len(static_policies) == 1:
            stmt = next(iter(static_policies.values()))
            merged_static[policy_id] = stmt
            statements[policy_id] = _summarize_statement(policy_id, policy_id, stmt)
        else:
            for idx, stmt in enumerate(static_policies.values()):
                key = f"{policy_id}#{idx}"
                merged_static[key] = stmt
                statements[key] = _summarize_statement(key, policy_id, stmt)

    payload = {"templates": {}, "staticPolicies": merged_static, "templateLinks": []}
    return CompiledPolicySet(
        policy_set=cedarpy.PolicySet.from_json_str(json.dumps(payload)),
        decimal_attrs=frozenset(decimal_attrs),
        datetime_attrs=frozenset(datetime_attrs),
        statements=statements,
    )


def _to_cedar_decimal(value: int | float) -> dict[str, Any]:
    if isinstance(value, float) and not math.isfinite(value):
        raise ValueError(f"Non-finite float not allowed in Cedar context: {value}")
    try:
        dec = Decimal(str(value)).quantize(_CEDAR_DEC_QUANT, rounding=ROUND_HALF_UP)
    except InvalidOperation as exc:
        raise ValueError(f"Invalid numeric value for Cedar decimal: {value}") from exc
    if dec < _CEDAR_DEC_MIN or dec > _CEDAR_DEC_MAX:
        raise ValueError(f"Value out of Cedar decimal range: {value}")
    return {"__extn": {"fn": "decimal", "arg": format(dec, "f")}}


def _to_cedar_datetime(value: str) -> dict[str, Any]:
    try:
        parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError(f"Invalid ISO-8601 datetime value: {value}") from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    else:
        parsed = parsed.astimezone(timezone.utc)
    return {"__extn": {"fn": "datetime", "arg": parsed.strftime("%Y-%m-%dT%H:%M:%SZ")}}


def _normalize_value(
    value: Any, *, force_decimal: bool = False, force_datetime: bool = False
) -> Any:
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        if force_decimal:
            return _to_cedar_decimal(value)
        if value < _CEDAR_INT_MIN or value > _CEDAR_INT_MAX:
            raise ValueError(f"Integer out of Cedar 64-bit range: {value}")
        return value
    if isinstance(value, float):
        return _to_cedar_decimal(value)
    if isinstance(value, str):
        if force_datetime:
            return _to_cedar_datetime(value)
        return value
    if isinstance(value, list):
        return [_normalize_value(item) for item in value]
    if isinstance(value, dict):
        return normalize_context(value)
    if value is None:
        raise ValueError("Null values are not allowed inside Cedar sets/lists.")
    raise ValueError(f"Unsupported Cedar context value type: {type(value).__name__}")


def normalize_context(
    context: dict[str, Any],
    *,
    decimal_attrs: frozenset[str] = frozenset(),
    datetime_attrs: frozenset[str] = frozenset(),
) -> dict[str, Any]:
    """Normalize MCP tool arguments into Cedar-compatible context values.

    - bool -> bool
    - int -> Cedar long (or Cedar decimal if referenced as decimal in compiled policies)
    - float -> Cedar decimal extension (4 decimal places)
    - str -> str (or Cedar datetime if referenced as datetime in compiled policies)
    - dict / list -> recursively normalized (None keys omitted from dicts)
    """
    if not isinstance(context, dict):
        raise ValueError("Context must be a JSON object.")
    normalized: dict[str, Any] = {}
    for key, val in context.items():
        if not isinstance(key, str):
            raise ValueError("Context keys must be strings.")
        if key in _FORBIDDEN_CONTEXT_KEYS:
            raise ValueError(f"Forbidden context key '{key}'.")
        if val is None:
            continue
        normalized[key] = _normalize_value(
            val,
            force_decimal=key in decimal_attrs,
            force_datetime=key in datetime_attrs,
        )
    return normalized


def _extract_policy_ids(reasons: list[str]) -> list[str]:
    return list(dict.fromkeys(reason.split("#", 1)[0] for reason in reasons))


def evaluate_policy_set(
    compiled: CompiledPolicySet,
    *,
    principal: Any,
    action: Any,
    resource: Any,
    context: Any,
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
            if _CONTROL_CHAR_RE.search(val):
                raise ValueError(f"Field '{field_name}' contains disallowed control characters.")

        request = {
            "principal": principal,
            "action": action,
            "resource": resource,
            "context": normalize_context(
                context,
                decimal_attrs=compiled.decimal_attrs,
                datetime_attrs=compiled.datetime_attrs,
            ),
        }
        result = cedarpy.is_authorized(request, compiled.policy_set, [])
        elapsed_ms = (time.perf_counter() - start) * 1000.0

        errors = list(result.diagnostics.errors)
        raw_reasons = list(result.diagnostics.reasons)
        matched = _extract_policy_ids(raw_reasons)
        if errors:
            return EvaluationOutcome.deny(elapsed_ms, errors, matched_policy_ids=matched)

        allowed = bool(result.allowed)
        explanation = (
            ""
            if allowed
            else _explain_denial(
                compiled,
                principal=principal,
                action=action,
                resource=resource,
                raw_context=context,
                matched_reasons=raw_reasons,
            )
        )
        return EvaluationOutcome(
            verdict="ALLOW" if allowed else "DENY",
            allowed=allowed,
            matched_policy_ids=matched,
            latency_ms=elapsed_ms,
            explanation=explanation,
        )
    except Exception as exc:
        elapsed_ms = (time.perf_counter() - start) * 1000.0
        return EvaluationOutcome.deny(elapsed_ms, [str(exc)])


class ActivePolicyCache:
    """Thread-safe cache for the compiled ACTIVE Cedar PolicySet."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._compiled: CompiledPolicySet | None = None

    def invalidate(self) -> None:
        with self._lock:
            self._compiled = None

    def get_or_compile(self, loader: Callable[[], list[tuple[str, str]]]) -> CompiledPolicySet:
        with self._lock:
            if self._compiled is None:
                self._compiled = compile_policy_set(loader())
            return self._compiled
