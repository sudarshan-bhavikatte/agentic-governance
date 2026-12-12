"""Deterministic compiler: structured policy rules -> valid Cedar text.

Inspired by AGP's decision/compiler.py: the LLM extracts structured JSON rules
(effect, principals, action, resource, typed conditions) and Python compiles them
deterministically into guaranteed-valid Cedar, eliminating LLM Cedar syntax errors.
"""
from __future__ import annotations

import math
import re
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
from typing import Any, Literal

from pydantic import BaseModel, Field

from app.engine import parse_static_policies

RuleEffect = Literal["permit", "forbid"]
ConditionOp = Literal[
    "eq",
    "neq",
    "gt",
    "gte",
    "lt",
    "lte",
    "in",
    "not_in",
    "contains",
    "not_contains",
    "between",
]

_ATTR_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_DECIMAL_METHODS: dict[str, str] = {
    "gt": "greaterThan",
    "gte": "greaterThanOrEqual",
    "lt": "lessThan",
    "lte": "lessThanOrEqual",
}
_CEDAR_DEC_MIN = Decimal("-922337203685477.5808")
_CEDAR_DEC_MAX = Decimal("922337203685477.5807")
_CEDAR_DEC_QUANT = Decimal("0.0001")


class CompileError(ValueError):
    """Raised when a structured rule cannot be compiled to valid Cedar."""


class RuleCondition(BaseModel):
    attribute: str = Field(..., min_length=1)
    operator: ConditionOp
    value: Any
    join: Literal["and", "or"] = "and"


class StructuredRule(BaseModel):
    effect: RuleEffect = "permit"
    principals: list[str] = Field(default_factory=list)
    action: str | None = None
    actions: list[str] = Field(default_factory=list)
    resource: str | None = None
    conditions: list[RuleCondition] = Field(default_factory=list)


def _escape_cedar_string(value: str) -> str:
    return (
        value.replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("\n", "\\n")
        .replace("\r", "\\r")
        .replace("\t", "\\t")
    )


def _escape_cedar_pattern(value: str) -> str:
    return _escape_cedar_string(value).replace("*", "\\*")


def _strip_entity_prefix(raw: str, expected_prefix: str) -> str:
    """Normalize either 'Agent::\"admin\"' or 'admin' -> 'admin'."""
    s = raw.strip()
    prefix = f"{expected_prefix}::"
    if s.startswith(prefix):
        s = s[len(prefix) :].strip()
    if len(s) >= 2 and s[0] == '"' and s[-1] == '"':
        s = s[1:-1]
    return s


def _decimal_literal(value: int | float) -> str:
    if isinstance(value, bool):
        raise CompileError("Boolean is not a valid numeric value.")
    if isinstance(value, float) and not math.isfinite(value):
        raise CompileError(f"Non-finite number not allowed: {value}")
    try:
        dec = Decimal(str(value)).quantize(_CEDAR_DEC_QUANT, rounding=ROUND_HALF_UP)
    except InvalidOperation as exc:
        raise CompileError(f"Invalid number for Cedar decimal: {value}") from exc
    if dec < _CEDAR_DEC_MIN or dec > _CEDAR_DEC_MAX:
        raise CompileError(f"Number out of Cedar decimal range: {value}")
    text = format(dec, "f")
    whole, frac = text.split(".", 1)
    frac = frac.rstrip("0") or "0"
    return f'decimal("{whole}.{frac}")'


def _is_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _scalar_literal(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, str):
        return f'"{_escape_cedar_string(value)}"'
    if _is_number(value):
        return _decimal_literal(value)
    raise CompileError(f"Unsupported scalar literal type: {type(value).__name__}")


def _compile_comparison(ref: str, op: ConditionOp, value: Any) -> str:
    if isinstance(value, bool):
        lit = "true" if value else "false"
        if op == "eq":
            return f"{ref} == {lit}"
        if op == "neq":
            return f"{ref} != {lit}"
        raise CompileError(f"Operator '{op}' is not valid for booleans.")

    if _is_number(value):
        lit = _decimal_literal(value)
        if op in _DECIMAL_METHODS:
            return f"{ref}.{_DECIMAL_METHODS[op]}({lit})"
        if op == "eq":
            return f"{ref} == {lit}"
        if op == "neq":
            return f"{ref} != {lit}"
        raise CompileError(f"Operator '{op}' is not valid for numbers.")

    if isinstance(value, str):
        if op == "eq":
            return f'{ref} == "{_escape_cedar_string(value)}"'
        if op == "neq":
            return f'{ref} != "{_escape_cedar_string(value)}"'
        if op == "contains":
            return f'{ref} like "*{_escape_cedar_pattern(value)}*"'
        if op == "not_contains":
            return f'!({ref} like "*{_escape_cedar_pattern(value)}*")'
        raise CompileError(f"Operator '{op}' is not valid for strings.")

    if isinstance(value, list):
        if op == "between":
            if len(value) != 2 or not (_is_number(value[0]) and _is_number(value[1])):
                raise CompileError("Operator 'between' requires a 2-element numeric list [low, high].")
            lo = _decimal_literal(value[0])
            hi = _decimal_literal(value[1])
            return f"{ref}.greaterThanOrEqual({lo}) && {ref}.lessThanOrEqual({hi})"
        if op in ("in", "not_in"):
            if not value:
                raise CompileError(f"Operator '{op}' requires a non-empty list.")
            lits = ", ".join(_scalar_literal(item) for item in value)
            expr = f"[{lits}].contains({ref})"
            return f"!({expr})" if op == "not_in" else expr
        raise CompileError(f"Operator '{op}' is not valid for lists.")

    raise CompileError(f"Unsupported condition value type: {type(value).__name__}")


def _compile_condition(cond: RuleCondition) -> str:
    attr = cond.attribute.strip()
    if not _ATTR_RE.match(attr):
        raise CompileError(f"Invalid context attribute name '{attr}'.")
    ref = f"context.{attr}"
    comp = _compile_comparison(ref, cond.operator, cond.value)
    return f"context has {attr} && {comp}"


def compile_rule_to_cedar(rule: StructuredRule) -> str:
    """Compile a single StructuredRule into valid Cedar policy text."""
    principals = [
        _strip_entity_prefix(p, "Agent")
        for p in rule.principals
        if isinstance(p, str) and p.strip()
    ]
    principals = [p for p in principals if p and p != "*"]

    raw_actions = list(rule.actions)
    if rule.action and rule.action.strip():
        raw_actions.insert(0, rule.action)
    actions = list(
        dict.fromkeys(
            a
            for a in (_strip_entity_prefix(x, "Action") for x in raw_actions if isinstance(x, str) and x.strip())
            if a and a != "*"
        )
    )

    resource = _strip_entity_prefix(rule.resource, "Tool") if rule.resource and rule.resource.strip() else ""
    if resource == "*":
        resource = ""

    # Scope clauses (strictly valid Cedar head syntax: never || or && in head!)
    when_clauses: list[str] = []
    if len(principals) == 1:
        principal_clause = f'principal == Agent::"{_escape_cedar_string(principals[0])}"'
    else:
        principal_clause = "principal"
        if len(principals) > 1:
            or_expr = " || ".join(
                f'principal == Agent::"{_escape_cedar_string(p)}"' for p in principals
            )
            when_clauses.append(f"({or_expr})")

    if len(actions) == 1:
        action_clause = f'action == Action::"{_escape_cedar_string(actions[0])}"'
    elif len(actions) > 1:
        action_list = ", ".join(f'Action::"{_escape_cedar_string(a)}"' for a in actions)
        action_clause = f"action in [{action_list}]"
    else:
        action_clause = "action"

    resource_clause = (
        f'resource == Tool::"{_escape_cedar_string(resource)}"' if resource else "resource"
    )

    if rule.conditions:
        groups: list[list[str]] = [[]]
        for idx, cond in enumerate(rule.conditions):
            expr = _compile_condition(cond)
            if idx > 0 and cond.join == "or":
                groups.append([])
            groups[-1].append(expr)
        if len(groups) == 1:
            cond_expr = " &&\n  ".join(groups[0])
        else:
            parts = [g[0] if len(g) == 1 else "(" + " && ".join(g) + ")" for g in groups]
            cond_expr = " ||\n  ".join(parts)
        when_clauses.append(cond_expr)

    text = (
        f"{rule.effect}(\n"
        f"  {principal_clause},\n"
        f"  {action_clause},\n"
        f"  {resource_clause}\n"
        ")"
    )
    if when_clauses:
        joined = " &&\n  ".join(when_clauses)
        text += f" when {{\n  {joined}\n}}"
    text += ";"
    return text


def compile_rules_to_cedar(rules: list[StructuredRule]) -> str:
    """Compile a list of StructuredRules into Cedar text and self-check via cedarpy."""
    if not rules:
        raise CompileError("At least one structured rule is required.")
    cedar_text = "\n\n".join(compile_rule_to_cedar(r) for r in rules)
    # Self-check: compiler must NEVER emit unparseable Cedar
    try:
        parse_static_policies(cedar_text)
    except ValueError as exc:
        raise CompileError(f"Compiler self-check failed: {exc}") from exc
    return cedar_text
