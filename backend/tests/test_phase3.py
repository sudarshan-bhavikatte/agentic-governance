from __future__ import annotations

import json
from pathlib import Path

from fastapi.testclient import TestClient

from app.extractor import ExtractionResult, parse_extraction_json
from app.main import create_app


REFUND_POLICY_CEDAR = """
permit(
    principal == Agent::"support-bot",
    action == Action::"process_refund",
    resource == Tool::"orders/process_refund"
) when {
    context.amount.lessThanOrEqual(decimal("500.00"))
};
""".strip()


class FakeExtractorClient:
    """Offline fake LLM extractor returning predetermined raw JSON responses."""

    def __init__(self, raw_json: str) -> None:
        self.raw_json = raw_json
        self.calls: list[tuple[str, str | None]] = []

    def extract(self, document_text: str, policy_name: str | None = None) -> ExtractionResult:
        self.calls.append((document_text, policy_name))
        return parse_extraction_json(self.raw_json, fallback_name=policy_name)


def _minimal_pdf_with_text(text: str) -> bytes:
    """Build a valid minimal single-page PDF containing ASCII text for offline tests."""
    escaped = text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
    stream = f"BT /F1 12 Tf 72 720 Td ({escaped}) Tj ET".encode("ascii")
    objects = [
        b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n",
        b"2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n",
        (
            b"3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
            b"/Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >> endobj\n"
        ),
        b"4 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> endobj\n",
        (
            f"5 0 obj << /Length {len(stream)} >> stream\n".encode("ascii")
            + stream
            + b"\nendstream endobj\n"
        ),
    ]
    out = bytearray(b"%PDF-1.4\n")
    offsets = [0]
    for obj in objects:
        offsets.append(len(out))
        out.extend(obj)
    xref_pos = len(out)
    out.extend(f"xref\n0 {len(objects) + 1}\n0000000000 65535 f \n".encode("ascii"))
    for off in offsets[1:]:
        out.extend(f"{off:010d} 00000 n \n".encode("ascii"))
    out.extend(
        f"trailer << /Size {len(objects) + 1} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode(
            "ascii"
        )
    )
    return bytes(out)


def _valid_refund_extraction_json() -> str:
    return json.dumps(
        {
            "name": "Support Refund Limit",
            "cedar_text": REFUND_POLICY_CEDAR,
            "tests": [
                {
                    "description": "Allow refund of $250.00",
                    "principal": 'Agent::"support-bot"',
                    "action": 'Action::"process_refund"',
                    "resource": 'Tool::"orders/process_refund"',
                    "context": {"amount": 250.0},
                    "expected_verdict": "ALLOW",
                },
                {
                    "description": "Deny refund of $650.00",
                    "principal": 'Agent::"support-bot"',
                    "action": 'Action::"process_refund"',
                    "resource": 'Tool::"orders/process_refund"',
                    "context": {"amount": 650.0},
                    "expected_verdict": "DENY",
                },
            ],
        }
    )


def test_extract_verify_activate_and_enforce_end_to_end(tmp_path: Path) -> None:
    fake = FakeExtractorClient(f"```json\n{_valid_refund_extraction_json()}\n```")
    app = create_app(db_path=tmp_path / "phase3.db", extractor=fake)

    with TestClient(app) as client:
        doc = "# Refund Policy\nSupport bots may refund up to $500.00 per order."
        ext = client.post("/extract", json={"document_text": doc})
        assert ext.status_code == 201
        body = ext.json()
        policy = body["policy"]
        tests = body["tests"]

        assert policy["status"] == "DRAFT"
        assert policy["name"] == "Support Refund Limit"
        assert policy["source_doc"] == doc
        assert len(tests) == 2

        # Cannot activate before verification
        assert client.post(f"/policies/{policy['id']}/activate").status_code == 409

        # Verify runs syntax + schema + conflict + generated tests
        ver = client.post(f"/policies/{policy['id']}/verify")
        assert ver.status_code == 200
        vbody = ver.json()
        assert vbody["verified"] is True
        assert vbody["status"] == "VERIFIED"
        assert vbody["tests_run"] == 2
        assert vbody["tests_passed"] == 2
        assert vbody["errors"] == []
        assert vbody["conflicts"] == []

        # Activate and enforce on /validate
        act = client.post(f"/policies/{policy['id']}/activate")
        assert act.status_code == 200
        assert act.json()["status"] == "ACTIVE"

        allow = client.post(
            "/validate",
            json={
                "principal": 'Agent::"support-bot"',
                "action": 'Action::"process_refund"',
                "resource": 'Tool::"orders/process_refund"',
                "context": {"amount": 300.0},
            },
        )
        assert allow.json()["verdict"] == "ALLOW"

        deny = client.post(
            "/validate",
            json={
                "principal": 'Agent::"support-bot"',
                "action": 'Action::"process_refund"',
                "resource": 'Tool::"orders/process_refund"',
                "context": {"amount": 700.0},
            },
        )
        assert deny.json()["verdict"] == "DENY"


def test_extract_pdf_upload_and_unconfigured_extractor(tmp_path: Path) -> None:
    # Without extractor configured -> 503
    app_no_llm = create_app(db_path=tmp_path / "no_llm.db", extractor=None)
    app_no_llm.state.extractor = None
    with TestClient(app_no_llm) as client:
        resp = client.post("/extract", json={"document_text": "Refunds up to $500."})
        assert resp.status_code == 503

    # With PDF multipart upload -> extracts text and creates DRAFT + tests
    fake = FakeExtractorClient(_valid_refund_extraction_json())
    app = create_app(db_path=tmp_path / "pdf.db", extractor=fake)
    pdf_bytes = _minimal_pdf_with_text("Support bots may refund up to 500 dollars.")
    with TestClient(app) as client:
        resp = client.post(
            "/extract",
            data={"name": "PDF Refund Policy"},
            files={"file": ("refund_policy.pdf", pdf_bytes, "application/pdf")},
        )
        assert resp.status_code == 201
        assert resp.json()["policy"]["name"] == "PDF Refund Policy"
        assert "500 dollars" in resp.json()["policy"]["source_doc"]
        assert len(fake.calls) == 1


def test_extract_rejects_malformed_llm_output(tmp_path: Path) -> None:
    bad_fake = FakeExtractorClient("not-json-at-all")
    app = create_app(db_path=tmp_path / "bad.db", extractor=bad_fake)
    with TestClient(app) as client:
        resp = client.post("/extract", json={"document_text": "Some policy"})
        assert resp.status_code == 422


def test_verifier_rejects_unknown_entity_schema(tmp_path: Path) -> None:
    app = create_app(db_path=tmp_path / "schema.db")
    with TestClient(app) as client:
        pol = client.post(
            "/policies",
            json={
                "name": "Wrong entity type",
                "cedar_text": (
                    'permit(principal == User::"alice", '
                    'action == Action::"process_refund", '
                    'resource == Tool::"orders/process_refund");'
                ),
            },
        ).json()

        ver = client.post(f"/policies/{pol['id']}/verify")
        assert ver.status_code == 422
        body = ver.json()
        assert body["verified"] is False
        assert any("expected 'Agent'" in e for e in body["errors"])
        assert client.post(f"/policies/{pol['id']}/activate").status_code == 409


def test_verifier_rejects_failing_policy_tests(tmp_path: Path) -> None:
    app = create_app(db_path=tmp_path / "failing_tests.db")
    with TestClient(app) as client:
        pol = client.post(
            "/policies",
            json={"name": "Refund <= 500", "cedar_text": REFUND_POLICY_CEDAR},
        ).json()
        pol_id = pol["id"]

        # Add one passing test and one failing test (expects ALLOW for $900)
        t1 = client.post(
            f"/policies/{pol_id}/tests",
            json={
                "description": "Valid $100 refund",
                "principal": 'Agent::"support-bot"',
                "action": 'Action::"process_refund"',
                "resource": 'Tool::"orders/process_refund"',
                "context": {"amount": 100.0},
                "expected_verdict": "ALLOW",
            },
        )
        assert t1.status_code == 201
        t2 = client.post(
            f"/policies/{pol_id}/tests",
            json={
                "description": "Broken expectation $900 refund",
                "principal": 'Agent::"support-bot"',
                "action": 'Action::"process_refund"',
                "resource": 'Tool::"orders/process_refund"',
                "context": {"amount": 900.0},
                "expected_verdict": "ALLOW",
            },
        )
        assert t2.status_code == 201
        assert len(client.get(f"/policies/{pol_id}/tests").json()) == 2

        ver = client.post(f"/policies/{pol_id}/verify")
        assert ver.status_code == 422
        body = ver.json()
        assert body["verified"] is False
        assert body["tests_run"] == 2
        assert body["tests_passed"] == 1
        assert len(body["test_results"]) == 2
        assert body["test_results"][1]["passed"] is False
        assert client.post(f"/policies/{pol_id}/activate").status_code == 409

        # Deleting the bad test lets verification succeed
        del_resp = client.delete(f"/policies/{pol_id}/tests/{t2.json()['id']}")
        assert del_resp.status_code == 204
        ver_ok = client.post(f"/policies/{pol_id}/verify")
        assert ver_ok.status_code == 200
        assert ver_ok.json()["verified"] is True


def test_verifier_detects_shadowed_forbid_contradiction_and_unreachable_rules(tmp_path: Path) -> None:
    app = create_app(db_path=tmp_path / "conflicts.db")
    with TestClient(app) as client:
        # 1. Same-policy unconditional forbid shadowing a permit
        p_shadow = client.post(
            "/policies",
            json={
                "name": "Shadowed permit",
                "cedar_text": """
                permit(principal == Agent::"support-bot", action == Action::"delete_order", resource == Tool::"orders/delete_order");
                forbid(principal, action == Action::"delete_order", resource);
                """,
            },
        ).json()
        v1 = client.post(f"/policies/{p_shadow['id']}/verify")
        assert v1.status_code == 422
        assert any("Shadowed permit" in c for c in v1.json()["conflicts"])

        # 2. Direct contradiction (identical scope + identical when condition)
        p_contra = client.post(
            "/policies",
            json={
                "name": "Direct contradiction",
                "cedar_text": """
                permit(principal == Agent::"support-bot", action == Action::"process_refund", resource == Tool::"orders/process_refund")
                when { context.amount.lessThanOrEqual(decimal("500.00")) };
                forbid(principal == Agent::"support-bot", action == Action::"process_refund", resource == Tool::"orders/process_refund")
                when { context.amount.lessThanOrEqual(decimal("500.00")) };
                """,
            },
        ).json()
        v2 = client.post(f"/policies/{p_contra['id']}/verify")
        assert v2.status_code == 422
        assert any("Direct conflict" in c for c in v2.json()["conflicts"])

        # 3. Vacuous / unreachable rule (when { false })
        p_dead = client.post(
            "/policies",
            json={
                "name": "Unreachable rule",
                "cedar_text": """
                permit(principal == Agent::"support-bot", action == Action::"create_order", resource == Tool::"orders/create_order")
                when { false };
                """,
            },
        ).json()
        v3 = client.post(f"/policies/{p_dead['id']}/verify")
        assert v3.status_code == 422
        assert any("Unreachable rule" in c for c in v3.json()["conflicts"])

        # 4. Cross-policy conflict: ACTIVE unconditional forbid blocks candidate permit
        active_forbid = client.post(
            "/policies",
            json={
                "name": "Active forbid delete",
                "cedar_text": 'forbid(principal, action == Action::"delete_order", resource);',
            },
        ).json()
        assert client.post(f"/policies/{active_forbid['id']}/verify").status_code == 200
        assert client.post(f"/policies/{active_forbid['id']}/activate").status_code == 200

        candidate_permit = client.post(
            "/policies",
            json={
                "name": "Candidate permit delete",
                "cedar_text": (
                    'permit(principal == Agent::"support-bot", '
                    'action == Action::"delete_order", '
                    'resource == Tool::"orders/delete_order");'
                ),
            },
        ).json()
        v4 = client.post(f"/policies/{candidate_permit['id']}/verify")
        assert v4.status_code == 422
        assert any("Shadowed permit" in c for c in v4.json()["conflicts"])
        assert client.post(f"/policies/{candidate_permit['id']}/activate").status_code == 409


def test_activate_gate_blocks_stale_verified_policy_on_new_conflict(tmp_path: Path) -> None:
    app = create_app(db_path=tmp_path / "stale_verify.db")
    with TestClient(app) as client:
        # Policy A verifies cleanly BEFORE Policy B is active
        pol_a = client.post(
            "/policies",
            json={
                "name": "Permit delete",
                "cedar_text": (
                    'permit(principal == Agent::"support-bot", '
                    'action == Action::"delete_order", '
                    'resource == Tool::"orders/delete_order");'
                ),
            },
        ).json()
        assert client.post(f"/policies/{pol_a['id']}/verify").status_code == 200

        # Policy B activates unconditional forbid on delete_order
        pol_b = client.post(
            "/policies",
            json={
                "name": "Forbid delete",
                "cedar_text": 'forbid(principal, action == Action::"delete_order", resource);',
            },
        ).json()
        assert client.post(f"/policies/{pol_b['id']}/verify").status_code == 200
        assert client.post(f"/policies/{pol_b['id']}/activate").status_code == 200

        # Activating stale-verified Policy A must now be blocked (422)
        act_a = client.post(f"/policies/{pol_a['id']}/activate")
        assert act_a.status_code == 422
        assert any("Shadowed permit" in c for c in act_a.json()["detail"]["conflicts"])


def test_structured_rules_compile_multi_principal_and_decimal_conditions(tmp_path: Path) -> None:
    structured_json = json.dumps(
        {
            "name": "Permit Save Reservation for GM and FD",
            "rules": [
                {
                    "effect": "permit",
                    "principals": ["GM", "FD"],
                    "action": "save_reservation",
                    "resource": "Reservation",
                    "conditions": [
                        {"attribute": "price", "operator": "gt", "value": 0},
                        {"attribute": "channel", "operator": "in", "value": ["web", "desk"]},
                    ],
                }
            ],
            "tests": [
                {
                    "description": "GM saves valid reservation",
                    "principal": "GM",
                    "action": "save_reservation",
                    "resource": "Reservation",
                    "context": {"price": 150.0, "channel": "web"},
                    "expected_verdict": "ALLOW",
                },
                {
                    "description": "FD saves valid reservation with int price",
                    "principal": 'Agent::"FD"',
                    "action": 'Action::"save_reservation"',
                    "resource": 'Tool::"Reservation"',
                    "context": {"price": 200, "channel": "desk"},
                    "expected_verdict": "ALLOW",
                },
                {
                    "description": "Guest denied",
                    "principal": "guest",
                    "action": "save_reservation",
                    "resource": "Reservation",
                    "context": {"price": 150.0, "channel": "web"},
                    "expected_verdict": "DENY",
                },
                {
                    "description": "Zero price denied",
                    "principal": "GM",
                    "action": "save_reservation",
                    "resource": "Reservation",
                    "context": {"price": 0.0, "channel": "web"},
                    "expected_verdict": "DENY",
                },
            ],
        }
    )

    fake = FakeExtractorClient(structured_json)
    app = create_app(db_path=tmp_path / "structured.db", extractor=fake)
    with TestClient(app) as client:
        ext = client.post(
            "/extract",
            json={"document_text": "GM and FD can save Reservation when price > 0 and channel is web or desk."},
        )
        assert ext.status_code == 201
        pol = ext.json()["policy"]
        assert "context has price" in pol["cedar_text"]
        assert 'principal == Agent::"GM" || principal == Agent::"FD"' in pol["cedar_text"]

        ver = client.post(f"/policies/{pol['id']}/verify")
        assert ver.status_code == 200
        vbody = ver.json()
        assert vbody["verified"] is True
        assert vbody["tests_run"] == 4
        assert vbody["tests_passed"] == 4

        act = client.post(f"/policies/{pol['id']}/activate")
        assert act.status_code == 200
        assert act.json()["status"] == "ACTIVE"


def test_compiler_handles_numeric_strings_iso_dates_and_rhs_attribute(tmp_path: Path) -> None:
    structured_json = json.dumps(
        {
            "name": "Date and Amount Rules",
            "rules": [
                {
                    "effect": "permit",
                    "principals": ["GM"],
                    "action": "book_room",
                    "resource": "Reservation",
                    "conditions": [
                        {"attribute": "amount", "operator": "lt", "value": "500.00"},
                        {"attribute": "check_in", "operator": "lt", "value": "2026-12-31"},
                        {"attribute": "discount", "operator": "lte", "rhs_attribute": "amount"},
                        {"attribute": "quantity", "operator": "lte", "value": "available_stock"},
                    ],
                }
            ],
            "tests": [
                {
                    "description": "Valid booking before deadline",
                    "principal": "GM",
                    "action": "book_room",
                    "resource": "Reservation",
                    "context": {"amount": 300, "check_in": "2026-06-15", "discount": 50, "quantity": 2, "available_stock": 5},
                    "expected_verdict": "ALLOW",
                },
                {
                    "description": "Booking after deadline denied",
                    "principal": "GM",
                    "action": "book_room",
                    "resource": "Reservation",
                    "context": {"amount": 300, "check_in": "2027-01-05", "discount": 50, "quantity": 2, "available_stock": 5},
                    "expected_verdict": "DENY",
                },
                {
                    "description": "Discount exceeding amount denied",
                    "principal": "GM",
                    "action": "book_room",
                    "resource": "Reservation",
                    "context": {"amount": 100, "check_in": "2026-06-15", "discount": 150, "quantity": 2, "available_stock": 5},
                    "expected_verdict": "DENY",
                },
                {
                    "description": "Quantity exceeding available_stock denied",
                    "principal": "GM",
                    "action": "book_room",
                    "resource": "Reservation",
                    "context": {"amount": 100, "check_in": "2026-06-15", "discount": 10, "quantity": 8, "available_stock": 5},
                    "expected_verdict": "DENY",
                },
            ],
        }
    )

    app = create_app(db_path=tmp_path / "dates.db", extractor=FakeExtractorClient(structured_json))
    with TestClient(app) as client:
        ext = client.post("/extract", json={"document_text": "GM can book rooms under $500 before 2026-12-31."})
        assert ext.status_code == 201
        pol = ext.json()["policy"]
        ver = client.post(f"/policies/{pol['id']}/verify")
        assert ver.status_code == 200
        assert ver.json()["verified"] is True
        assert ver.json()["tests_passed"] == 4



