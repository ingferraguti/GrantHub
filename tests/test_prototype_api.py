from pathlib import Path
from concurrent.futures import ThreadPoolExecutor

import pytest
from fastapi.testclient import TestClient

from granthub.db import connect, migrate
from granthub.web import create_app
from seeds.dev_seed import load


@pytest.fixture
def prototype(tmp_path: Path):
    database = tmp_path / "prototype.sqlite3"
    conn = connect(str(database))
    migrate(conn)
    load(conn)
    conn.close()
    return TestClient(create_app(db_path=str(database))), str(database)


def headers(user_id: str) -> dict[str, str]:
    return {"X-GrantHub-User": user_id}


def request_payload(application_id="app-erp", role_id="role-erp-read"):
    answers = {"businessReason": "Attività operativa sintetica", "highPrivilege": False}
    if application_id == "app-crm":
        answers = {"region": "Italia Nord"}
    return {
        "target_employee_id": "emp-1",
        "general_reason": "Necessità sintetica verificabile",
        "submit": True,
        "items": [{
            "application_id": application_id,
            "role_ids": [role_id],
            "organization_unit_ids": ["ou-alpha-it"],
            "purpose_ids": ["purpose-ops"],
            "answers": answers,
        }],
    }


def test_health_identity_catalog_and_deny_by_default(prototype):
    client, _ = prototype
    assert client.get("/health").json()["status"] == "ok"
    identities = client.get("/api/v1/dev/identities").json()
    assert len(identities) >= 8
    assert all(identity["id"] != "user-system" for identity in identities)
    assert client.get("/api/v1/applications").status_code == 401
    assert client.get("/api/v1/applications", headers=headers("user-1")).status_code == 200
    assert client.post("/api/v1/applications", headers=headers("user-1"), json={"code": "NO", "name": "Denied"}).status_code == 403
    visible_to_manager = client.get("/api/v1/employees", headers=headers("user-5")).json()
    assert {row["id"] for row in visible_to_manager} == {"emp-1", "emp-2", "emp-3"}
    requester_requests = client.get("/api/v1/requests", headers=headers("user-1")).json()["items"]
    assert requester_requests
    assert all(row["target_employee_id"] == "emp-1" for row in requester_requests)
    assert all(row["request_number"] != "GRH-2026-0003" for row in requester_requests)


def test_sqlite_connection_can_move_between_worker_threads():
    conn = connect()
    migrate(conn)
    with ThreadPoolExecutor(max_workers=1) as executor:
        assert executor.submit(lambda: conn.execute("SELECT 1").fetchone()[0]).result() == 1
    conn.close()


def test_attachment_is_bounded_hashed_and_audited(prototype):
    client, _ = prototype
    response = client.post(
        "/api/v1/requests/req-draft/attachments?filename=autorizzazione.txt",
        headers=headers("user-1") | {"Content-Type": "application/octet-stream"},
        content=b"contenuto sintetico",
    )
    assert response.status_code == 201
    assert response.json()["scan_status"] == "SIMULATED_CLEAN"
    audit = client.get("/api/v1/audit?q=ATTACHMENT", headers=headers("user-auditor")).json()
    assert any(row["action"] == "ATTACHMENT_UPLOADED" for row in audit)


def test_manual_mixed_workflow_creates_grant_and_audit(prototype):
    client, _ = prototype
    response = client.post("/api/v1/requests", headers=headers("user-1"), json=request_payload())
    assert response.status_code == 201
    request = response.json()
    item_id = request["items"][0]["id"]

    privacy_step = client.get("/api/v1/approvals", headers=headers("user-4")).json()[0]
    response = client.post(
        f"/api/v1/approvals/{privacy_step['id']}/decision",
        headers=headers("user-4"),
        json={"decision": "APPROVE", "note": "Finalità coerente", "expected_item_version": privacy_step["item_version"]},
    )
    assert response.status_code == 200

    application_step = client.get("/api/v1/approvals", headers=headers("user-2")).json()[0]
    response = client.post(
        f"/api/v1/approvals/{application_step['id']}/decision",
        headers=headers("user-2"),
        json={"decision": "APPROVE", "note": "Profilo coerente", "expected_item_version": application_step["item_version"]},
    )
    assert response.status_code == 200

    execution = next(row for row in client.get("/api/v1/technical-executions", headers=headers("user-3")).json() if row["item_id"] == item_id)
    assert execution["operation_type"] == "VERIFY"
    response = client.post(
        f"/api/v1/technical-executions/{execution['id']}/complete",
        headers=headers("user-3"),
        json={"success": True, "notes": "Verifica tecnica completata"},
    )
    assert response.status_code == 200
    assert response.json()["status"] == "COMPLETED"
    grants = client.get("/api/v1/grants?employee_id=emp-1", headers=headers("user-1")).json()
    assert any(grant["application_id"] == "app-erp" and grant["status"] == "ACTIVE" for grant in grants)
    audit = client.get("/api/v1/audit", headers=headers("user-auditor")).json()
    actions = {row["action"] for row in audit}
    assert {"ACCESS_REQUEST_SUBMITTED", "APPROVAL_APPROVE", "ACCESS_GRANT_ACTIVATED"} <= actions


def test_automatic_provisioning_and_rejection_paths(prototype):
    client, _ = prototype
    response = client.post("/api/v1/requests", headers=headers("user-1"), json=request_payload("app-crm", "role-crm-read"))
    assert response.status_code == 201
    step = next(row for row in client.get("/api/v1/approvals", headers=headers("user-2")).json() if row["request_id"] == response.json()["id"])
    completed = client.post(
        f"/api/v1/approvals/{step['id']}/decision", headers=headers("user-2"),
        json={"decision": "APPROVE", "note": "Approvazione sintetica", "expected_item_version": step["item_version"]},
    )
    assert completed.status_code == 200 and completed.json()["status"] == "COMPLETED"
    grants = client.get("/api/v1/grants?employee_id=emp-1", headers=headers("user-functional-admin")).json()
    assert any(row["application_id"] == "app-crm" for row in grants)

    rejected_request = client.post("/api/v1/requests", headers=headers("user-1"), json=request_payload("app-crm", "role-crm-read")).json()
    step = next(row for row in client.get("/api/v1/approvals", headers=headers("user-2")).json() if row["request_id"] == rejected_request["id"])
    rejected = client.post(
        f"/api/v1/approvals/{step['id']}/decision", headers=headers("user-2"),
        json={"decision": "REJECT", "note": "Profilo non necessario", "expected_item_version": step["item_version"]},
    )
    assert rejected.status_code == 200 and rejected.json()["status"] == "REJECTED"


def test_scoped_manual_revocation_and_termination_job(prototype):
    client, database = prototype
    # Build a grant for a subordinate through the end-to-end flow.
    request = client.post("/api/v1/requests", headers=headers("user-1"), json=request_payload()).json()
    for actor in ("user-4", "user-2"):
        step = next(row for row in client.get("/api/v1/approvals", headers=headers(actor)).json() if row["request_id"] == request["id"])
        client.post(f"/api/v1/approvals/{step['id']}/decision", headers=headers(actor), json={"decision": "APPROVE", "note": "ok", "expected_item_version": step["item_version"]})
    execution = next(row for row in client.get("/api/v1/technical-executions", headers=headers("user-3")).json() if row["item_id"] == request["items"][0]["id"])
    client.post(f"/api/v1/technical-executions/{execution['id']}/complete", headers=headers("user-3"), json={"success": True, "notes": "ok"})
    grant = next(row for row in client.get("/api/v1/grants", headers=headers("user-5")).json() if row["employee_profile_id"] == "emp-1")
    revoked = client.post(f"/api/v1/grants/{grant['id']}/revocations", headers=headers("user-5"), json={"reason": "Cambio mansione sintetico"})
    assert revoked.status_code == 201
    rev_execution = next(row for row in client.get("/api/v1/technical-executions", headers=headers("user-3")).json() if row["item_id"] == revoked.json()["item_id"])
    client.post(f"/api/v1/technical-executions/{rev_execution['id']}/complete", headers=headers("user-3"), json={"success": True, "notes": "Revocato"})
    assert next(row for row in client.get("/api/v1/grants", headers=headers("user-5")).json() if row["id"] == grant["id"])["status"] == "REVOKED"

    # Create a second, automatically provisioned grant, then terminate the employee.
    automatic = client.post("/api/v1/requests", headers=headers("user-1"), json=request_payload("app-crm", "role-crm-read")).json()
    step = next(row for row in client.get("/api/v1/approvals", headers=headers("user-2")).json() if row["request_id"] == automatic["id"])
    client.post(f"/api/v1/approvals/{step['id']}/decision", headers=headers("user-2"), json={"decision": "APPROVE", "note": "ok", "expected_item_version": step["item_version"]})
    conn = connect(database)
    conn.execute("UPDATE employee_profiles SET relationship_status='TERMINATED',relationship_end_date='2026-08-01' WHERE id='emp-1'")
    conn.commit(); conn.close()
    job = client.post("/api/v1/jobs/terminations", headers=headers("user-technical-admin"))
    assert job.status_code == 200 and job.json()["processed"] == 1
    assert job.json()["created"][0]["revocation_id"]


def test_application_configuration_is_versioned(prototype):
    client, _ = prototype
    payload = {
        "code": "DOC", "name": "Documentale sintetico", "description": "Demo", "provisioning_mode": "MANUAL",
        "requires_application_owner_validation": True, "allows_temporary_grants": True,
        "roles": [{"code": "USER", "name": "Utente"}],
        "fields": [{"key": "reason", "label": "Motivazione", "type": "TEXTAREA", "required": True}],
    }
    created = client.post("/api/v1/applications", headers=headers("user-functional-admin"), json=payload)
    assert created.status_code == 201
    app = created.json()
    payload["name"] = "Documentale sintetico aggiornato"
    payload["fields"][0]["label"] = "Nuova etichetta"
    published = client.put(f"/api/v1/applications/{app['id']}/configuration?expected_version=1", headers=headers("user-functional-admin"), json=payload)
    assert published.status_code == 200 and published.json()["configuration_version"] == 2
    conflict = client.put(f"/api/v1/applications/{app['id']}/configuration?expected_version=1", headers=headers("user-functional-admin"), json=payload)
    assert conflict.status_code == 409


def test_return_for_changes_resubmit_and_simulated_signature(prototype):
    client, _ = prototype
    request = client.post("/api/v1/requests", headers=headers("user-1"), json=request_payload("app-crm", "role-crm-read")).json()
    step = next(row for row in client.get("/api/v1/approvals", headers=headers("user-2")).json() if row["request_id"] == request["id"])
    returned = client.post(
        f"/api/v1/approvals/{step['id']}/decision", headers=headers("user-2"),
        json={"decision": "RETURN", "note": "Specificare meglio l'area", "expected_item_version": step["item_version"]},
    )
    assert returned.status_code == 200
    item = returned.json()["items"][0]
    assert item["status"] == "DRAFT"
    resubmitted = client.post(
        f"/api/v1/request-items/{item['id']}/resubmit", headers=headers("user-1"),
        json={"answers": {"region": "Italia Centro"}, "expected_item_version": item["version"]},
    )
    assert resubmitted.status_code == 200 and resubmitted.json()["items"][0]["status"] == "PENDING_APPROVAL"

    signature_payload = request_payload("app-dwh", "role-dwh-read")
    signature_payload["items"][0]["answers"] = {"reportPurpose": "Controllo sintetico"}
    signed_request = client.post("/api/v1/requests", headers=headers("user-1"), json=signature_payload).json()
    signature_step = next(row for row in client.get("/api/v1/approvals", headers=headers("user-1")).json() if row["request_id"] == signed_request["id"])
    signed = client.post(
        f"/api/v1/approvals/{signature_step['id']}/decision", headers=headers("user-1"),
        json={"decision": "SIGN", "note": "Firma simulata", "expected_item_version": signature_step["item_version"]},
    )
    assert signed.status_code == 200
    assert signed.json()["items"][0]["status"] == "PENDING_TECHNICAL_EXECUTION"
