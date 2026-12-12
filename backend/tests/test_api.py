from __future__ import annotations

import statistics
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.main import create_app


REFUND_PERMIT_CEDAR = """
permit(
    principal == Agent::"support-bot",
    action == Action::"process_refund",
    resource == Tool::"orders/process_refund"
) when {
    context.amount.lessThanOrEqual(decimal("500.00"))
};
""".strip()

REFUND_FORBID_HIGH_RISK = """
forbid(
    principal == Agent::"support-bot",
    action == Action::"process_refund",
    resource == Tool::"orders/process_refund"
) when {
    context.risk_tier == "high"
};
""".strip()

CREATE_ORDER_PERMIT_INT = """
permit(
    principal == Agent::"support-bot",
    action == Action::"create_order",
    resource == Tool::"orders/create_order"
) when {
    context.item_count > 0 && context.item_count <= 20 && context.meta.approved == true
};
""".strip()


@pytest.fixture()
def client(tmp_path: Path):
    app = create_app(db_path=tmp_path / "test.db")
    with TestClient(app) as test_client:
        yield test_client


def _create_and_activate(client: TestClient, name: str, cedar_text: str) -> str:
    created = client.post("/policies", json={"name": name, "cedar_text": cedar_text})
    assert created.status_code == 201
    policy_id = created.json()["id"]

    verified = client.post(f"/policies/{policy_id}/verify")
    assert verified.status_code == 200
    assert verified.json()["verified"] is True
    assert verified.json()["status"] == "VERIFIED"

    activated = client.post(f"/policies/{policy_id}/activate")
    assert activated.status_code == 200
    assert activated.json()["status"] == "ACTIVE"
    assert activated.json()["activated_at"] is not None
    return policy_id


def test_health(client: TestClient) -> None:
    resp = client.get("/health")
    assert resp.status_code == 200
    assert resp.json() == {"status": "ok"}


def test_policy_crud_and_lifecycle_gating(client: TestClient) -> None:
    # Create DRAFT policy
    create_resp = client.post(
        "/policies",
        json={
            "name": "Refund <= $500",
            "source_doc": "Support bots may refund up to $500.",
            "cedar_text": REFUND_PERMIT_CEDAR,
        },
    )
    assert create_resp.status_code == 201
    policy = create_resp.json()
    policy_id = policy["id"]
    assert policy["status"] == "DRAFT"
    assert policy["activated_at"] is None

    # Cannot activate DRAFT without verifying first
    act_fail = client.post(f"/policies/{policy_id}/activate")
    assert act_fail.status_code == 409

    # DRAFT policy is NOT enforced on /validate (default-deny)
    val_draft = client.post(
        "/validate",
        json={
            "principal": 'Agent::"support-bot"',
            "action": 'Action::"process_refund"',
            "resource": 'Tool::"orders/process_refund"',
            "context": {"amount": 100.0},
        },
    )
    assert val_draft.status_code == 200
    assert val_draft.json()["verdict"] == "DENY"
    assert val_draft.json()["allowed"] is False

    # Verify -> VERIFIED, still not enforced until ACTIVE
    ver_resp = client.post(f"/policies/{policy_id}/verify")
    assert ver_resp.status_code == 200
    assert ver_resp.json()["status"] == "VERIFIED"

    val_verified = client.post(
        "/validate",
        json={
            "principal": 'Agent::"support-bot"',
            "action": 'Action::"process_refund"',
            "resource": 'Tool::"orders/process_refund"',
            "context": {"amount": 100.0},
        },
    )
    assert val_verified.json()["verdict"] == "DENY"

    # Activate -> ACTIVE, now enforced
    act_ok = client.post(f"/policies/{policy_id}/activate")
    assert act_ok.status_code == 200
    assert act_ok.json()["status"] == "ACTIVE"

    val_active = client.post(
        "/validate",
        json={
            "principal": 'Agent::"support-bot"',
            "action": 'Action::"process_refund"',
            "resource": 'Tool::"orders/process_refund"',
            "context": {"amount": 250.50},
        },
    )
    assert val_active.json()["verdict"] == "ALLOW"
    assert val_active.json()["allowed"] is True
    assert val_active.json()["matched_policy_ids"] == [policy_id]

    # Editing cedar_text on ACTIVE policy resets it to DRAFT and removes enforcement
    edit_resp = client.put(
        f"/policies/{policy_id}",
        json={"cedar_text": REFUND_PERMIT_CEDAR.replace("500.00", "200.00")},
    )
    assert edit_resp.status_code == 200
    assert edit_resp.json()["status"] == "DRAFT"
    assert edit_resp.json()["activated_at"] is None

    val_after_edit = client.post(
        "/validate",
        json={
            "principal": 'Agent::"support-bot"',
            "action": 'Action::"process_refund"',
            "resource": 'Tool::"orders/process_refund"',
            "context": {"amount": 100.0},
        },
    )
    assert val_after_edit.json()["verdict"] == "DENY"

    # Delete policy
    del_resp = client.delete(f"/policies/{policy_id}")
    assert del_resp.status_code == 204
    assert client.get(f"/policies/{policy_id}").status_code == 404


def test_verify_rejects_invalid_cedar_syntax(client: TestClient) -> None:
    created = client.post(
        "/policies",
        json={"name": "Broken", "cedar_text": "permit(principal == Agent::"},
    )
    policy_id = created.json()["id"]

    ver = client.post(f"/policies/{policy_id}/verify")
    assert ver.status_code == 422
    body = ver.json()
    assert body["verified"] is False
    assert body["status"] == "DRAFT"
    assert len(body["errors"]) >= 1

    # Still blocked from activation
    assert client.post(f"/policies/{policy_id}/activate").status_code == 409


def test_permit_decimal_nested_context_and_forbid_override(client: TestClient) -> None:
    permit_id = _create_and_activate(client, "Refund permit", REFUND_PERMIT_CEDAR)
    forbid_id = _create_and_activate(client, "Refund forbid high risk", REFUND_FORBID_HIGH_RISK)
    order_id = _create_and_activate(client, "Create order", CREATE_ORDER_PERMIT_INT)

    # Allowed refund <= 500.00 with low risk (both float and JS whole-number int)
    r_ok = client.post(
        "/validate",
        json={
            "principal": 'Agent::"support-bot"',
            "action": 'Action::"process_refund"',
            "resource": 'Tool::"orders/process_refund"',
            "context": {"amount": 499.99, "risk_tier": "low", "optional_note": None},
        },
    )
    assert r_ok.json()["verdict"] == "ALLOW"
    assert r_ok.json()["matched_policy_ids"] == [permit_id]

    r_exact_int = client.post(
        "/validate",
        json={
            "principal": 'Agent::"support-bot"',
            "action": 'Action::"process_refund"',
            "resource": 'Tool::"orders/process_refund"',
            "context": {"amount": 500, "risk_tier": "low"},
        },
    )
    assert r_exact_int.json()["verdict"] == "ALLOW"
    assert r_exact_int.json()["matched_policy_ids"] == [permit_id]

    # Denied refund > 500.00
    r_over = client.post(
        "/validate",
        json={
            "principal": 'Agent::"support-bot"',
            "action": 'Action::"process_refund"',
            "resource": 'Tool::"orders/process_refund"',
            "context": {"amount": 500.01, "risk_tier": "low"},
        },
    )
    assert r_over.json()["verdict"] == "DENY"
    assert r_over.json()["matched_policy_ids"] == []

    # Forbid overrides permit even when amount <= 500.00
    r_forbid = client.post(
        "/validate",
        json={
            "principal": 'Agent::"support-bot"',
            "action": 'Action::"process_refund"',
            "resource": 'Tool::"orders/process_refund"',
            "context": {"amount": 50.0, "risk_tier": "high"},
        },
    )
    assert r_forbid.json()["verdict"] == "DENY"
    assert r_forbid.json()["allowed"] is False
    assert r_forbid.json()["matched_policy_ids"] == [forbid_id]

    # Nested dict + int + bool context
    r_order = client.post(
        "/validate",
        json={
            "principal": 'Agent::"support-bot"',
            "action": 'Action::"create_order"',
            "resource": 'Tool::"orders/create_order"',
            "context": {"item_count": 5, "meta": {"approved": True}},
        },
    )
    assert r_order.json()["verdict"] == "ALLOW"
    assert r_order.json()["matched_policy_ids"] == [order_id]

    # Deactivate removes enforcement
    deact = client.post(f"/policies/{order_id}/deactivate")
    assert deact.status_code == 200
    assert deact.json()["status"] == "VERIFIED"

    r_order_after = client.post(
        "/validate",
        json={
            "principal": 'Agent::"support-bot"',
            "action": 'Action::"create_order"',
            "resource": 'Tool::"orders/create_order"',
            "context": {"item_count": 5, "meta": {"approved": True}},
        },
    )
    assert r_order_after.json()["verdict"] == "DENY"


def test_fail_closed_on_malformed_inputs_and_eval_errors(client: TestClient) -> None:
    _create_and_activate(client, "Refund permit", REFUND_PERMIT_CEDAR)

    # 1. Invalid raw JSON
    r_bad_json = client.post(
        "/validate",
        content=b"{not-valid-json",
        headers={"content-type": "application/json"},
    )
    assert r_bad_json.status_code == 200
    assert r_bad_json.json()["verdict"] == "DENY"
    assert r_bad_json.json()["errors"]

    # 2. Non-object JSON body
    r_list = client.post("/validate", json=["unexpected"])
    assert r_list.status_code == 200
    assert r_list.json()["verdict"] == "DENY"

    # 3. Malformed Cedar entity string
    r_entity = client.post(
        "/validate",
        json={
            "principal": "not-a-valid-entity",
            "action": 'Action::"process_refund"',
            "resource": 'Tool::"orders/process_refund"',
            "context": {"amount": 10.0},
        },
    )
    assert r_entity.status_code == 200
    assert r_entity.json()["verdict"] == "DENY"
    assert r_entity.json()["errors"]

    # 4. Missing required context attribute triggers Cedar eval error -> fail-closed DENY
    r_missing_attr = client.post(
        "/validate",
        json={
            "principal": 'Agent::"support-bot"',
            "action": 'Action::"process_refund"',
            "resource": 'Tool::"orders/process_refund"',
            "context": {},
        },
    )
    assert r_missing_attr.status_code == 200
    assert r_missing_attr.json()["verdict"] == "DENY"
    assert r_missing_attr.json()["errors"]

    # 5. Null inside list -> normalization error -> fail-closed DENY
    r_null_list = client.post(
        "/validate",
        json={
            "principal": 'Agent::"support-bot"',
            "action": 'Action::"process_refund"',
            "resource": 'Tool::"orders/process_refund"',
            "context": {"amount": 10.0, "tags": ["ok", None]},
        },
    )
    assert r_null_list.status_code == 200
    assert r_null_list.json()["verdict"] == "DENY"

    # 6. Invalid mode -> fail-closed DENY
    r_mode = client.post(
        "/validate",
        json={
            "principal": 'Agent::"support-bot"',
            "action": 'Action::"process_refund"',
            "resource": 'Tool::"orders/process_refund"',
            "context": {"amount": 10.0},
            "mode": "bypass",
        },
    )
    assert r_mode.status_code == 200
    assert r_mode.json()["verdict"] == "DENY"
    assert r_mode.json()["mode"] == "enforce"

    # Every fail-closed /validate call must be logged in decisions
    decisions = client.get("/decisions").json()
    assert len(decisions) == 6
    assert all(d["verdict"] == "DENY" for d in decisions)


def test_simulate_is_isolated_from_audit_log(client: TestClient) -> None:
    # Create a DRAFT policy (not active)
    draft = client.post(
        "/policies",
        json={"name": "Draft refund", "cedar_text": REFUND_PERMIT_CEDAR},
    ).json()

    assert client.get("/decisions").json() == []

    # Simulate against raw candidate cedar_text
    sim_raw = client.post(
        "/simulate",
        json={
            "principal": 'Agent::"support-bot"',
            "action": 'Action::"process_refund"',
            "resource": 'Tool::"orders/process_refund"',
            "context": {"amount": 125.25},
            "cedar_text": REFUND_PERMIT_CEDAR,
        },
    )
    assert sim_raw.status_code == 200
    assert sim_raw.json()["verdict"] == "ALLOW"

    # Simulate against DRAFT policy_id
    sim_draft = client.post(
        "/simulate",
        json={
            "principal": 'Agent::"support-bot"',
            "action": 'Action::"process_refund"',
            "resource": 'Tool::"orders/process_refund"',
            "context": {"amount": 900.0},
            "policy_ids": [draft["id"]],
        },
    )
    assert sim_draft.status_code == 200
    assert sim_draft.json()["verdict"] == "DENY"

    # Simulate against current ACTIVE policies (empty -> DENY)
    sim_active = client.post(
        "/simulate",
        json={
            "principal": 'Agent::"support-bot"',
            "action": 'Action::"process_refund"',
            "resource": 'Tool::"orders/process_refund"',
            "context": {"amount": 50.0},
        },
    )
    assert sim_active.status_code == 200
    assert sim_active.json()["verdict"] == "DENY"

    # Audit log must remain completely empty!
    assert client.get("/decisions").json() == []


def test_decisions_query_filters_and_shadow_mode(client: TestClient) -> None:
    _create_and_activate(client, "Refund permit", REFUND_PERMIT_CEDAR)

    client.post(
        "/validate",
        json={
            "principal": 'Agent::"support-bot"',
            "action": 'Action::"process_refund"',
            "resource": 'Tool::"orders/process_refund"',
            "context": {"amount": 50.0},
            "mode": "enforce",
        },
    )
    client.post(
        "/validate",
        json={
            "principal": 'Agent::"support-bot"',
            "action": 'Action::"delete_order"',
            "resource": 'Tool::"orders/delete_order"',
            "context": {"order_id": "ord_1"},
            "mode": "shadow",
        },
    )

    all_decs = client.get("/decisions").json()
    assert len(all_decs) == 2

    only_allow = client.get("/decisions", params={"verdict": "ALLOW"}).json()
    assert len(only_allow) == 1
    assert only_allow[0]["verdict"] == "ALLOW"

    only_shadow = client.get("/decisions", params={"mode": "shadow"}).json()
    assert len(only_shadow) == 1
    assert only_shadow[0]["verdict"] == "DENY"
    assert only_shadow[0]["mode"] == "shadow"

    # Audit log is append-only (no DELETE or PUT route)
    assert client.delete("/decisions").status_code == 405


def test_validate_local_latency_under_5ms_p99(client: TestClient) -> None:
    _create_and_activate(client, "Refund permit", REFUND_PERMIT_CEDAR)
    _create_and_activate(client, "Refund forbid", REFUND_FORBID_HIGH_RISK)

    # Warm cache with 1 call
    client.post(
        "/validate",
        json={
            "principal": 'Agent::"support-bot"',
            "action": 'Action::"process_refund"',
            "resource": 'Tool::"orders/process_refund"',
            "context": {"amount": 100.0, "risk_tier": "low"},
        },
    )

    latencies: list[float] = []
    for i in range(100):
        resp = client.post(
            "/validate",
            json={
                "principal": 'Agent::"support-bot"',
                "action": 'Action::"process_refund"',
                "resource": 'Tool::"orders/process_refund"',
                "context": {"amount": float(i + 1), "risk_tier": "low"},
            },
        )
        assert resp.status_code == 200
        assert resp.json()["verdict"] == "ALLOW"
        latencies.append(resp.json()["latency_ms"])

    p99 = statistics.quantiles(latencies, n=100)[98]
    assert p99 < 5.0, f"Expected p99 < 5.0ms, got {p99:.4f}ms"


def test_nan_float_fails_closed_and_decisions_stay_serializable(client: TestClient) -> None:
    _create_and_activate(client, "Refund permit", REFUND_PERMIT_CEDAR)
    raw = (
        b'{"principal":"Agent::\\"support-bot\\"",'
        b'"action":"Action::\\"process_refund\\"",'
        b'"resource":"Tool::\\"orders/process_refund\\"",'
        b'"context":{"amount":NaN}}'
    )
    resp = client.post("/validate", content=raw, headers={"content-type": "application/json"})
    assert resp.status_code == 200
    assert resp.json()["verdict"] == "DENY"

    decs = client.get("/decisions")
    assert decs.status_code == 200
    assert decs.json()[0]["arguments"]["amount"] == "nan"


def test_multi_statement_policy_maps_back_to_single_policy_id(client: TestClient) -> None:
    combined = f"{REFUND_PERMIT_CEDAR}\n\n{REFUND_FORBID_HIGH_RISK}"
    pol_id = _create_and_activate(client, "Combined refund rules", combined)

    r_ok = client.post(
        "/validate",
        json={
            "principal": 'Agent::"support-bot"',
            "action": 'Action::"process_refund"',
            "resource": 'Tool::"orders/process_refund"',
            "context": {"amount": 25.0, "risk_tier": "low"},
        },
    )
    assert r_ok.json()["verdict"] == "ALLOW"
    assert r_ok.json()["matched_policy_ids"] == [pol_id]

    r_deny = client.post(
        "/validate",
        json={
            "principal": 'Agent::"support-bot"',
            "action": 'Action::"process_refund"',
            "resource": 'Tool::"orders/process_refund"',
            "context": {"amount": 25.0, "risk_tier": "high"},
        },
    )
    assert r_deny.json()["verdict"] == "DENY"
    assert r_deny.json()["matched_policy_ids"] == [pol_id]

