"""Lightweight Z3 formal verifier for Cedar policy pre-activation checks.

Runs ONLY during pre-activation verification (/verify and /activate), never on the
/validate runtime hot path. Translates Cedar JSON AST conditions into Z3 constraints
to detect:
  1. Unsatisfiable / unreachable rules (e.g. amount > 500 && amount < 100)
  2. Semantic forbid-shadowing (e.g. forbid when amount > 100 shadowing permit when amount > 200)

Unsupported Cedar expressions (e.g. wildcard `like` or set `contains`) are soundly
over-approximated as unconstrained boolean symbols keyed by canonical AST JSON,
preventing false-positive rejections.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation
from typing import Any

import z3

_SOLVER_TIMEOUT_MS = 500
_DECIMAL_OPS = frozenset({"lessThan", "lessThanOrEqual", "greaterThan", "greaterThanOrEqual"})


class _Translator:
    def __init__(self) -> None:
        self._opaque: dict[str, z3.BoolRef] = {}

    def _opaque_bool(self, node: Any) -> z3.BoolRef:
        key = json.dumps(node, sort_keys=True)
        if key not in self._opaque:
            self._opaque[key] = z3.Bool(f"opaque_{len(self._opaque)}")
        return self._opaque[key]

    def _attr_name(self, node: Any) -> str | None:
        if isinstance(node, dict) and "." in node:
            dot = node["."]
            if (
                isinstance(dot, dict)
                and dot.get("left") == {"Var": "context"}
                and isinstance(dot.get("attr"), str)
            ):
                return dot["attr"]
        return None

    def _to_real(self, node: Any) -> z3.ArithRef | None:
        if not isinstance(node, dict):
            return None
        attr = self._attr_name(node)
        if attr is not None:
            return z3.Real(f"ctx_num_{attr}")
        if "Value" in node:
            val = node["Value"]
            if isinstance(val, int) and not isinstance(val, bool):
                return z3.RealVal(val)
        if "decimal" in node and isinstance(node["decimal"], list) and node["decimal"]:
            first = node["decimal"][0]
            if isinstance(first, dict) and isinstance(first.get("Value"), str):
                try:
                    Decimal(first["Value"])
                    return z3.RealVal(first["Value"])
                except InvalidOperation:
                    return None
        if "datetime" in node and isinstance(node["datetime"], list) and node["datetime"]:
            first = node["datetime"][0]
            if isinstance(first, dict) and isinstance(first.get("Value"), str):
                try:
                    dt = datetime.fromisoformat(first["Value"].replace("Z", "+00:00"))
                    if dt.tzinfo is None:
                        dt = dt.replace(tzinfo=timezone.utc)
                    return z3.RealVal(str(dt.timestamp()))
                except ValueError:
                    return None
        return None

    def _to_str(self, node: Any) -> z3.SeqRef | None:
        if not isinstance(node, dict):
            return None
        attr = self._attr_name(node)
        if attr is not None:
            return z3.String(f"ctx_str_{attr}")
        if "Var" in node and isinstance(node["Var"], str):
            return z3.String(f"var_{node['Var']}")
        if "Value" in node:
            val = node["Value"]
            if isinstance(val, str):
                return z3.StringVal(val)
            if isinstance(val, dict) and "__entity" in val and isinstance(val["__entity"], dict):
                ent = val["__entity"]
                return z3.StringVal(f'{ent.get("type", "")}::"{ent.get("id", "")}"')
        return None

    def _to_bool_scalar(self, node: Any) -> z3.BoolRef | None:
        if not isinstance(node, dict):
            return None
        attr = self._attr_name(node)
        if attr is not None:
            return z3.Bool(f"ctx_bool_{attr}")
        if "Value" in node and isinstance(node["Value"], bool):
            return z3.BoolVal(node["Value"])
        return None

    def _translate_eq(self, left: Any, right: Any, *, negated: bool) -> z3.BoolRef:
        # Pick sort based on whichever side carries a typed literal, falling back to string.
        def _has_bool_lit(n: Any) -> bool:
            return isinstance(n, dict) and isinstance(n.get("Value"), bool)

        def _has_num_lit(n: Any) -> bool:
            if not isinstance(n, dict):
                return False
            if "decimal" in n or "datetime" in n:
                return True
            val = n.get("Value")
            return isinstance(val, int) and not isinstance(val, bool)

        expr: z3.BoolRef | None = None
        if _has_bool_lit(left) or _has_bool_lit(right):
            l_b, r_b = self._to_bool_scalar(left), self._to_bool_scalar(right)
            if l_b is not None and r_b is not None:
                expr = l_b == r_b
        elif _has_num_lit(left) or _has_num_lit(right):
            l_r, r_r = self._to_real(left), self._to_real(right)
            if l_r is not None and r_r is not None:
                expr = l_r == r_r
        else:
            l_s, r_s = self._to_str(left), self._to_str(right)
            if l_s is not None and r_s is not None:
                expr = l_s == r_s

        if expr is None:
            return self._opaque_bool({"!=" if negated else "==": {"left": left, "right": right}})
        return z3.Not(expr) if negated else expr

    def translate_expr(self, node: Any) -> z3.BoolRef:
        if not isinstance(node, dict):
            return self._opaque_bool(node)

        if "Value" in node and isinstance(node["Value"], bool):
            return z3.BoolVal(node["Value"])

        attr = self._attr_name(node)
        if attr is not None:
            return z3.Bool(f"ctx_bool_{attr}")

        if "has" in node and isinstance(node["has"], dict):
            h = node["has"]
            if h.get("left") == {"Var": "context"} and isinstance(h.get("attr"), str):
                return z3.Bool(f"ctx_has_{h['attr']}")
            return self._opaque_bool(node)

        if "!" in node and isinstance(node["!"], dict):
            return z3.Not(self.translate_expr(node["!"].get("arg")))

        if "&&" in node and isinstance(node["&&"], dict):
            return z3.And(
                self.translate_expr(node["&&"].get("left")),
                self.translate_expr(node["&&"].get("right")),
            )

        if "||" in node and isinstance(node["||"], dict):
            return z3.Or(
                self.translate_expr(node["||"].get("left")),
                self.translate_expr(node["||"].get("right")),
            )

        if "==" in node and isinstance(node["=="], dict):
            return self._translate_eq(
                node["=="].get("left"), node["=="].get("right"), negated=False
            )

        if "!=" in node and isinstance(node["!="], dict):
            return self._translate_eq(
                node["!="].get("left"), node["!="].get("right"), negated=True
            )

        for op in ("<", "<=", ">", ">="):
            if op in node and isinstance(node[op], dict):
                l_r = self._to_real(node[op].get("left"))
                r_r = self._to_real(node[op].get("right"))
                if l_r is not None and r_r is not None:
                    if op == "<":
                        return l_r < r_r
                    if op == "<=":
                        return l_r <= r_r
                    if op == ">":
                        return l_r > r_r
                    return l_r >= r_r
                return self._opaque_bool(node)

        for dec_op in _DECIMAL_OPS:
            if dec_op in node and isinstance(node[dec_op], list) and len(node[dec_op]) == 2:
                l_r = self._to_real(node[dec_op][0])
                r_r = self._to_real(node[dec_op][1])
                if l_r is not None and r_r is not None:
                    if dec_op == "lessThan":
                        return l_r < r_r
                    if dec_op == "lessThanOrEqual":
                        return l_r <= r_r
                    if dec_op == "greaterThan":
                        return l_r > r_r
                    return l_r >= r_r
                return self._opaque_bool(node)

        return self._opaque_bool(node)

    def translate_conditions(self, conditions: list[dict[str, Any]]) -> z3.BoolRef:
        if not conditions:
            return z3.BoolVal(True)
        clauses: list[z3.BoolRef] = []
        for cond in conditions:
            if not isinstance(cond, dict):
                continue
            expr = self.translate_expr(cond.get("body"))
            if cond.get("kind") == "unless":
                expr = z3.Not(expr)
            clauses.append(expr)
        return z3.And(*clauses) if clauses else z3.BoolVal(True)


def check_statement_satisfiable(conditions: list[dict[str, Any]]) -> bool:
    """Return False only when Z3 formally proves a statement's conditions are unsatisfiable."""
    if not conditions:
        return True
    translator = _Translator()
    formula = translator.translate_conditions(conditions)
    solver = z3.Solver()
    solver.set("timeout", _SOLVER_TIMEOUT_MS)
    solver.add(formula)
    return solver.check() != z3.unsat


def check_forbid_shadows_permit(
    permit_conditions: list[dict[str, Any]],
    forbid_conditions: list[dict[str, Any]],
) -> bool:
    """Return True when Z3 proves every input satisfying `permit` also satisfies `forbid`."""
    translator = _Translator()
    permit_f = translator.translate_conditions(permit_conditions)
    forbid_f = translator.translate_conditions(forbid_conditions)
    solver = z3.Solver()
    solver.set("timeout", _SOLVER_TIMEOUT_MS)
    # Shadowed iff (permit_f AND NOT forbid_f) is unsatisfiable
    solver.add(z3.And(permit_f, z3.Not(forbid_f)))
    return solver.check() == z3.unsat

