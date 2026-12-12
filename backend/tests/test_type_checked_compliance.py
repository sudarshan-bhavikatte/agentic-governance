from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.compiler import CompileError, RuleCondition, StructuredRule, compile_rules_to_cedar
from app.db import Database
from app.extractor import (
    ExtractionResult,
    OpenRouterExtractorClient,
    parse_extraction_json,
    sanitize_document_text,
)
from app.main import create_app
from app.models import PolicyTestCreate, SymbolRegistry


# --- 1. Concept-Symbol Registry & Extraction Sanitization ---


def test_symbol_registry_allows_registered_and_rejects_drifted_symbols() -> None:
    registry = SymbolRegistry(
        principals=["support-bot"],
        actions=["process_refund"],
        resources=["orders/process_refund"],
        attributes=["amount", "max_limit"],
    )

    valid_rule = StructuredRule(
        effect="permit",
        principals=["support-bot"],
        action="process_refund",
        resource="orders/process_refund",
        conditions=[RuleCondition(attribute="amount", operator="lte", rhs_attribute="max_limit")],
    )
    cedar = compile_rules_to_cedar([valid_rule], registry=registry)
    assert 'Action::"process_refund"' in cedar

    drifted_action = StructuredRule(
        effect="permit",
        principals=["support-bot"],
        action="refund_order",  # synonym drift!
        resource="orders/process_refund",
        conditions=[RuleCondition(attribute="amount", operator="lte", value=500.0)],
    )
    with pytest.raises(CompileError, match="unregistered action 'refund_order'"):
        compile_rules_to_cedar([drifted_action], registry=registry)

    drifted_attr = StructuredRule(
        effect="permit",
        principals=["support-bot"],
        action="process_refund",
        resource="orders/process_refund",
        conditions=[RuleCondition(attribute="refund_total", operator="lte", value=500.0)],
    )
    with pytest.raises(CompileError, match="unregistered attribute 'refund_total'"):
        compile_rules_to_cedar([drifted_attr], registry=registry)


def test_parse_extraction_json_blocks_raw_cedar_bypass_when_registry_enforced() -> None:
    registry = SymbolRegistry(actions=["process_refund"])
    raw = json.dumps(
        {
            "name": "Bypass attempt",
            "cedar_text": 'permit(principal, action == Action::"delete_order", resource);',
            "tests": [
                {
                    "description": "t1",
                    "principal": 'Agent::"bot"',
                    "action": 'Action::"delete_order"',
                    "resource": 'Tool::"orders/delete_order"',
                    "context": {},
                    "expected_verdict": "ALLOW",
                }
            ],
        }
    )
    with pytest.raises(ValueError, match="must return structured 'rules'"):
        parse_extraction_json(raw, symbol_registry=registry)


def test_extractor_self_repairs_symbol_drift_via_registry() -> None:
    registry = SymbolRegistry(
        principals=["support-bot"],
        actions=["process_refund"],
        resources=["orders/process_refund"],
        attributes=["amount"],
    )
    drifted_response = json.dumps(
        {
            "name": "Refund Cap",
            "concept_map": {"refund": "refund_order"},
            "rules": [
                {
                    "effect": "permit",
                    "principals": ["support-bot"],
                    "action": "refund_order",
                    "resource": "orders/process_refund",
                    "conditions": [{"attribute": "amount", "operator": "lte", "value": 500.0}],
                }
            ],
            "tests": [
                {
                    "description": "Under cap",
                    "principal": "support-bot",
                    "action": "process_refund",
                    "resource": "orders/process_refund",
                    "context": {"amount": 100.0},
                    "expected_verdict": "ALLOW",
                }
            ],
        }
    )
    repaired_response = json.dumps(
        {
            "name": "Refund Cap",
            "concept_map": {"refund": "process_refund", "dollar cap": "amount"},
            "rules": [
                {
                    "effect": "permit",
                    "principals": ["support-bot"],
                    "action": "process_refund",
                    "resource": "orders/process_refund",
                    "conditions": [{"attribute": "amount", "operator": "lte", "value": 500.0}],
                }
            ],
            "tests": [
                {
                    "description": "Under cap",
                    "principal": "support-bot",
                    "action": "process_refund",
                    "resource": "orders/process_refund",
                    "context": {"amount": 100.0},
                    "expected_verdict": "ALLOW",
                }
            ],
        }
    )

    calls: list[list[dict[str, str]]] = []
    responses = iter([drifted_response, repaired_response])

    client = OpenRouterExtractorClient(api_key="fake-key")

    def fake_chat(messages: list[dict[str, str]]) -> str:
        calls.append(messages)
        return next(responses)

    client._chat = fake_chat  # type: ignore[method-assign]
    result = client.extract("Allow support-bot to issue refunds up to $500.", symbol_registry=registry)

    assert len(calls) == 2
    assert "unregistered action 'refund_order'" in calls[1][-1]["content"]
    assert "<policy_document>" in calls[0][1]["content"]
    assert result.concept_map == {"refund": "process_refund", "dollar cap": "amount"}
    assert 'Action::"process_refund"' in result.cedar_text


def test_sanitize_document_text_strips_control_chars() -> None:
    assert sanitize_document_text("Allow\x00 refunds\x07\r\nup to 500.") == "Allow refunds\nup to 500."
    with pytest.raises(ValueError, match="empty after sanitization"):
        sanitize_document_text("\x00\x01\x02   ")


def test_extract_endpoint_returns_concept_map() -> None:
    class StubExtractor:
        def extract(
            self,
            document_text: str,
            policy_name: str | None = None,
            symbol_registry: SymbolRegistry | None = None,
        ) -> ExtractionResult:
            assert symbol_registry is not None
            assert symbol_registry.actions == ["process_refund"]
            return ExtractionResult(
                name=policy_name or "Refund Policy",
                cedar_text='permit(principal == Agent::"support-bot", action == Action::"process_refund", resource == Tool::"orders/process_refund");',
                tests=[
                    PolicyTestCreate(
                        description="Allow refund",
                        principal='Agent::"support-bot"',
                        action='Action::"process_refund"',
                        resource='Tool::"orders/process_refund"',
                        context={},
                        expected_verdict="ALLOW",
                    )
                ],
                concept_map={"refund": "process_refund"},
            )

    app = create_app(db_path=":memory:", extractor=StubExtractor())
    with TestClient(app) as client:
        res = client.post(
            "/extract",
            json={
                "name": "Refunds",
                "document_text": "Allow refunds.",
                "symbol_registry": {"actions": ["process_refund"]},
            },
        )
        assert res.status_code == 201, res.text
        body = res.json()
        assert body["concept_map"] == {"refund": "process_refund"}


# --- 2. Deterministic Right-to-Explanation & DB Migration ---


def test_deterministic_explanations_across_forbid_default_deny_and_fail_closed() -> None:
    app = create_app(db_path=":memory:")
    with TestClient(app) as client:
        cedar = """
permit(
  principal == Agent::"support-bot",
  action == Action::"process_refund",
  resource == Tool::"orders/process_refund"
) when {
  context has amount && context.amount.lessThanOrEqual(decimal("500.0"))
};

forbid(
  principal == Agent::"support-bot",
  action == Action::"process_refund",
  resource == Tool::"orders/process_refund"
) when {
  context has risk_tier && context.risk_tier == "blocked"
};
"""
        pol = client.post("/policies", json={"name": "Refunds", "cedar_text": cedar}).json()
        assert client.post(f"/policies/{pol['id']}/verify").status_code == 200
        assert client.post(f"/policies/{pol['id']}/activate").status_code == 200

        # Case 1: ALLOW -> empty explanation
        ok = client.post(
            "/validate",
            json={
                "principal": 'Agent::"support-bot"',
                "action": 'Action::"process_refund"',
                "resource": 'Tool::"orders/process_refund"',
                "context": {"amount": 200.0},
            },
        ).json()
        assert ok["verdict"] == "ALLOW"
        assert ok["explanation"] == ""

        # Case 2: Explicit forbid matched
        forbid_res = client.post(
            "/validate",
            json={
                "principal": 'Agent::"support-bot"',
                "action": 'Action::"process_refund"',
                "resource": 'Tool::"orders/process_refund"',
                "context": {"amount": 100.0, "risk_tier": "blocked"},
            },
        ).json()
        assert forbid_res["verdict"] == "DENY"
        assert "forbid policy" in forbid_res["explanation"]
        assert 'risk_tier == "blocked"' in forbid_res["explanation"]
        assert 'risk_tier="blocked"' in forbid_res["explanation"]

        # Case 3: Default-deny on failed permit condition
        cap_res = client.post(
            "/validate",
            json={
                "principal": 'Agent::"support-bot"',
                "action": 'Action::"process_refund"',
                "resource": 'Tool::"orders/process_refund"',
                "context": {"amount": 650.0},
            },
        ).json()
        assert cap_res["verdict"] == "DENY"
        assert "default-deny" in cap_res["explanation"]
        assert "amount <= 500.0" in cap_res["explanation"]
        assert "amount=650.0" in cap_res["explanation"]

        # Case 4: Default-deny on uncovered action/resource
        uncovered = client.post(
            "/validate",
            json={
                "principal": 'Agent::"support-bot"',
                "action": 'Action::"delete_order"',
                "resource": 'Tool::"orders/delete_order"',
                "context": {},
            },
        ).json()
        assert uncovered["verdict"] == "DENY"
        assert "no active permit policy covers" in uncovered["explanation"]

        # Case 5: Fail-closed on forbidden prototype key & control char in entity UID
        proto = client.post(
            "/validate",
            json={
                "principal": 'Agent::"support-bot"',
                "action": 'Action::"process_refund"',
                "resource": 'Tool::"orders/process_refund"',
                "context": {"__proto__": {"admin": True}, "amount": 10.0},
            },
        ).json()
        assert proto["verdict"] == "DENY"
        assert "Forbidden context key" in proto["explanation"]

        ctrl = client.post(
            "/validate",
            json={
                "principal": 'Agent::"support\x00bot"',
                "action": 'Action::"process_refund"',
                "resource": 'Tool::"orders/process_refund"',
                "context": {"amount": 10.0},
            },
        ).json()
        assert ctrl["verdict"] == "DENY"
        assert "control characters" in ctrl["explanation"]

        # Case 6: Persisted in append-only decisions audit log
        decisions = client.get("/decisions", params={"verdict": "DENY"}).json()
        assert any("amount <= 500.0" in d["explanation"] for d in decisions)

        # Case 7: /simulate returns explanation without writing to decisions
        before_count = len(client.get("/decisions").json())
        sim = client.post(
            "/simulate",
            json={
                "principal": 'Agent::"support-bot"',
                "action": 'Action::"process_refund"',
                "resource": 'Tool::"orders/process_refund"',
                "context": {"amount": 900.0},
            },
        ).json()
        assert sim["verdict"] == "DENY"
        assert "amount <= 500.0" in sim["explanation"]
        assert len(client.get("/decisions").json()) == before_count


def test_legacy_sqlite_db_migrates_explanation_column(tmp_path: Path) -> None:
    db_file = tmp_path / "legacy.db"
    conn = sqlite3.connect(db_file)
    conn.executescript(
        """
        CREATE TABLE decisions (
            id TEXT PRIMARY KEY,
            timestamp TEXT NOT NULL,
            principal TEXT NOT NULL,
            tool TEXT NOT NULL,
            arguments_json TEXT NOT NULL,
            verdict TEXT NOT NULL,
            matched_policy_ids_json TEXT NOT NULL,
            latency_ms REAL NOT NULL,
            mode TEXT NOT NULL DEFAULT 'enforce'
        );
        INSERT INTO decisions VALUES (
            'dec_legacy1', '2026-01-01T00:00:00+00:00', 'Agent::"bot"', 'Action::"a"',
            '{}', 'DENY', '[]', 0.2, 'enforce'
        );
        """
    )
    conn.commit()
    conn.close()

    db = Database(db_file)
    rows = db.list_decisions()
    db.close()
    assert len(rows) == 1
    assert rows[0]["id"] == "dec_legacy1"
    assert rows[0]["explanation"] == ""


# --- 3. Z3 Formal Pre-Activation Verification ---


def test_z3_rejects_unsatisfiable_arithmetic_and_boolean_conditions() -> None:
    app = create_app(db_path=":memory:")
    with TestClient(app) as client:
        unsat_arith = """
permit(
  principal == Agent::"support-bot",
  action == Action::"process_refund",
  resource == Tool::"orders/process_refund"
) when {
  context has amount &&
  context.amount.greaterThan(decimal("500.0")) &&
  context.amount.lessThan(decimal("100.0"))
};
"""
        pol = client.post("/policies", json={"name": "Unsat Arith", "cedar_text": unsat_arith}).json()
        res = client.post(f"/policies/{pol['id']}/verify")
        assert res.status_code == 422
        assert any("Z3 proved condition constraints are unsatisfiable" in c for c in res.json()["conflicts"])

        unsat_bool = """
permit(
  principal == Agent::"support-bot",
  action == Action::"process_refund",
  resource == Tool::"orders/process_refund"
) when {
  context has approved && context.approved == true && context.approved == false
};
"""
        pol2 = client.post("/policies", json={"name": "Unsat Bool", "cedar_text": unsat_bool}).json()
        res2 = client.post(f"/policies/{pol2['id']}/verify")
        assert res2.status_code == 422
        assert any("Z3 proved condition constraints are unsatisfiable" in c for c in res2.json()["conflicts"])


def test_z3_detects_semantic_forbid_shadowing_and_allows_non_shadowed_rules() -> None:
    app = create_app(db_path=":memory:")
    with TestClient(app) as client:
        # Semantic shadow: forbid when amount > 100 completely overrides permit when amount > 200
        shadowed = """
permit(
  principal == Agent::"support-bot",
  action == Action::"process_refund",
  resource == Tool::"orders/process_refund"
) when {
  context has amount && context.amount.greaterThan(decimal("200.0"))
};

forbid(
  principal == Agent::"support-bot",
  action == Action::"process_refund",
  resource == Tool::"orders/process_refund"
) when {
  context has amount && context.amount.greaterThan(decimal("100.0"))
};
"""
        pol = client.post("/policies", json={"name": "Semantic Shadow", "cedar_text": shadowed}).json()
        res = client.post(f"/policies/{pol['id']}/verify")
        assert res.status_code == 422
        assert any("Semantic shadowed permit" in c for c in res.json()["conflicts"])

        # Non-shadowed: permit amount > 100, forbid amount > 500 (100 < amount <= 500 is still permitted)
        valid_band = """
permit(
  principal == Agent::"support-bot",
  action == Action::"process_refund",
  resource == Tool::"orders/process_refund"
) when {
  context has amount && context.amount.greaterThan(decimal("100.0"))
};

forbid(
  principal == Agent::"support-bot",
  action == Action::"process_refund",
  resource == Tool::"orders/process_refund"
) when {
  context has amount && context.amount.greaterThan(decimal("500.0"))
};
"""
        pol2 = client.post("/policies", json={"name": "Valid Band", "cedar_text": valid_band}).json()
        res2 = client.post(f"/policies/{pol2['id']}/verify")
        assert res2.status_code == 200, res2.text
        assert res2.json()["verified"] is True

        # Unsupported `like` expression must over-approximate soundly (no false-positive rejection)
        like_policy = """
permit(
  principal == Agent::"support-bot",
  action == Action::"process_refund",
  resource == Tool::"orders/process_refund"
) when {
  context has note && context.note like "*approved*"
};

forbid(
  principal == Agent::"support-bot",
  action == Action::"process_refund",
  resource == Tool::"orders/process_refund"
) when {
  context has note && context.note like "*fraud*"
};
"""
        pol3 = client.post("/policies", json={"name": "Like Safe", "cedar_text": like_policy}).json()
        res3 = client.post(f"/policies/{pol3['id']}/verify")
        assert res3.status_code == 200, res3.text
        assert res3.json()["verified"] is True

