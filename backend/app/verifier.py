from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any

from app.engine import compile_policy_set, evaluate_policy_set, parse_static_policies
from app.formal import check_forbid_shadows_permit, check_statement_satisfiable
from app.models import TestExecutionResult

EXPECTED_SLOT_TYPES: dict[str, str] = {
    "principal": "Agent",
    "action": "Action",
    "resource": "Tool",
}


@dataclass(frozen=True)
class _ParsedStatement:
    policy_id: str
    label: str
    effect: str  # "permit" | "forbid"
    principal: dict[str, Any]
    action: dict[str, Any]
    resource: dict[str, Any]
    conditions: list[dict[str, Any]]


@dataclass(frozen=True)
class VerificationReport:
    verified: bool
    errors: list[str] = field(default_factory=list)
    conflicts: list[str] = field(default_factory=list)
    test_results: list[TestExecutionResult] = field(default_factory=list)


def _extract_slot_entity_types(slot: dict[str, Any]) -> list[str]:
    types: list[str] = []
    if "entity" in slot and isinstance(slot["entity"], dict) and "type" in slot["entity"]:
        types.append(str(slot["entity"]["type"]))
    if "entities" in slot and isinstance(slot["entities"], list):
        for ent in slot["entities"]:
            if isinstance(ent, dict) and "type" in ent:
                types.append(str(ent["type"]))
    if "entity_type" in slot and isinstance(slot["entity_type"], str):
        types.append(slot["entity_type"])
    return types


def _validate_entity_schema(stmt: _ParsedStatement) -> list[str]:
    errors: list[str] = []
    for slot_name, expected_type in EXPECTED_SLOT_TYPES.items():
        slot = getattr(stmt, slot_name)
        for found_type in _extract_slot_entity_types(slot):
            if found_type != expected_type:
                errors.append(
                    f"Schema error in {stmt.label}: {slot_name} uses entity type '{found_type}', expected '{expected_type}'."
                )
    return errors


def _slot_subsumes(broader: dict[str, Any], narrower: dict[str, Any]) -> bool:
    """Return True if a Cedar scope slot statically subsumes another slot."""
    if broader.get("op") == "All":
        return True
    if broader == narrower:
        return True
    if broader.get("op") == "in" and isinstance(broader.get("entities"), list):
        if narrower.get("op") == "==" and narrower.get("entity") in broader["entities"]:
            return True
    return False


def _scope_subsumes(broader: _ParsedStatement, narrower: _ParsedStatement) -> bool:
    return (
        _slot_subsumes(broader.principal, narrower.principal)
        and _slot_subsumes(broader.action, narrower.action)
        and _slot_subsumes(broader.resource, narrower.resource)
    )


def _is_vacuous_condition(cond: dict[str, Any]) -> bool:
    kind = cond.get("kind")
    body = cond.get("body")
    if not isinstance(body, dict) or "Value" not in body:
        return False
    return (kind == "when" and body["Value"] is False) or (kind == "unless" and body["Value"] is True)


def _to_statements(policy_id: str, static_policies: dict[str, Any]) -> list[_ParsedStatement]:
    statements: list[_ParsedStatement] = []
    for key, raw in static_policies.items():
        statements.append(
            _ParsedStatement(
                policy_id=policy_id,
                label=f"{policy_id}:{key}",
                effect=str(raw.get("effect", "")),
                principal=raw.get("principal") or {},
                action=raw.get("action") or {},
                resource=raw.get("resource") or {},
                conditions=list(raw.get("conditions") or []),
            )
        )
    return statements


def _conditions_key(conditions: list[dict[str, Any]]) -> str:
    return json.dumps(conditions, sort_keys=True)


def _detect_conflicts(
    candidate_stmts: list[_ParsedStatement],
    active_stmts: list[_ParsedStatement],
) -> list[str]:
    conflicts: list[str] = []

    # 1. Unreachable / vacuous / formally unsatisfiable rules in candidate
    for stmt in candidate_stmts:
        if any(_is_vacuous_condition(c) for c in stmt.conditions):
            conflicts.append(
                f"Unreachable rule in {stmt.label}: condition is statically false and can never match."
            )
        elif stmt.conditions and not check_statement_satisfiable(stmt.conditions):
            conflicts.append(
                f"Unreachable rule in {stmt.label}: Z3 proved condition constraints are unsatisfiable."
            )

    all_stmts = candidate_stmts + active_stmts
    permits = [s for s in all_stmts if s.effect == "permit"]
    forbids = [s for s in all_stmts if s.effect == "forbid"]

    candidate_ids = {s.policy_id for s in candidate_stmts}

    for permit in permits:
        for forbid in forbids:
            # Only report conflicts involving the candidate policy itself.
            if permit.policy_id not in candidate_ids and forbid.policy_id not in candidate_ids:
                continue

            # 2. Unconditional forbid whose scope subsumes a permit -> shadowed permit
            if not forbid.conditions and _scope_subsumes(forbid, permit):
                conflicts.append(
                    f"Shadowed permit: {permit.label} is completely overridden by unconditional forbid {forbid.label}."
                )
                continue

            # 3. Direct contradiction: identical scope and identical conditions with opposite effects
            if (
                permit.principal == forbid.principal
                and permit.action == forbid.action
                and permit.resource == forbid.resource
                and _conditions_key(permit.conditions) == _conditions_key(forbid.conditions)
            ):
                conflicts.append(
                    f"Direct conflict: {permit.label} and {forbid.label} have identical scope and conditions."
                )
                continue

            # 4. Semantic forbid-shadowing proven by Z3 (e.g. forbid amount > 100 shadows permit amount > 200)
            if _scope_subsumes(forbid, permit) and check_forbid_shadows_permit(
                permit.conditions, forbid.conditions
            ):
                conflicts.append(
                    f"Semantic shadowed permit: Z3 proved {permit.label} is completely overridden by forbid {forbid.label}."
                )

    return conflicts


def verify_policy_candidate(
    *,
    policy_id: str,
    cedar_text: str,
    tests: list[dict[str, Any]],
    active_policies: list[tuple[str, str]],
) -> VerificationReport:
    """Run all pre-activation verification checks deterministically (zero LLM calls)."""
    try:
        candidate_static = parse_static_policies(cedar_text)
    except ValueError as exc:
        return VerificationReport(verified=False, errors=[str(exc)])

    candidate_stmts = _to_statements(policy_id, candidate_static)

    # 1. Schema / entity type checks
    errors: list[str] = []
    for stmt in candidate_stmts:
        errors.extend(_validate_entity_schema(stmt))

    # 2. Conflict & shadowed-forbid checks (within candidate + against other ACTIVE policies)
    active_stmts: list[_ParsedStatement] = []
    for active_id, active_cedar in active_policies:
        if active_id == policy_id:
            continue
        try:
            active_stmts.extend(_to_statements(active_id, parse_static_policies(active_cedar)))
        except ValueError as exc:
            errors.append(f"Active policy '{active_id}' failed to parse during conflict check: {exc}")

    conflicts = _detect_conflicts(candidate_stmts, active_stmts)

    # 3. Execute associated policy_tests against compiled candidate policy
    test_results: list[TestExecutionResult] = []
    if tests:
        policy_set = compile_policy_set([(policy_id, cedar_text)])
        for test in tests:
            outcome = evaluate_policy_set(
                policy_set,
                principal=test["principal"],
                action=test["action"],
                resource=test["resource"],
                context=test.get("context", {}),
            )
            passed = outcome.verdict == test["expected_verdict"] and not outcome.errors
            test_results.append(
                TestExecutionResult(
                    test_id=test["id"],
                    description=test.get("description", ""),
                    expected_verdict=test["expected_verdict"],
                    actual_verdict=outcome.verdict,
                    passed=passed,
                    matched_policy_ids=outcome.matched_policy_ids,
                    errors=outcome.errors,
                )
            )
            if not passed:
                errors.append(
                    f"Test '{test.get('description') or test['id']}' failed: "
                    f"expected {test['expected_verdict']}, got {outcome.verdict}."
                )

    verified = not errors and not conflicts and all(t.passed for t in test_results)
    return VerificationReport(
        verified=verified,
        errors=errors,
        conflicts=conflicts,
        test_results=test_results,
    )

