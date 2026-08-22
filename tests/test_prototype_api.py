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


def privacy_payload():
    return {
        "processes_personal_data": True,
        "data_subject_categories": ["Dipendenti"],
        "personal_data_categories": ["Dati identificativi", "Dati operativi"],
        "recipient_categories": ["Personale autorizzato"],
        "hosting_locations": ["Italia"],
        "retention_policy": "Durata del rapporto e termini di legge.",
        "security_measures": ["RBAC", "Cifratura in transito", "Audit"],
        "privacy_contact": "privacy@example.invalid",
        "supplier_role": "NONE",
    }


def register_payload():
    return {
        "record_role": "CONTROLLER", "status": "DRAFT",
        "controller_name": "Alpha SpA", "controller_contact": "privacy@example.invalid",
        "purposes": ["Reporting direzionale"], "legal_bases": ["Legittimo interesse"],
        "data_subject_categories": ["Dipendenti"],
        "personal_data_categories": ["Dati identificativi", "Dati lavorativi"],
        "recipient_categories": ["Direzione"], "erasure_time_limits": "Dieci anni o minor termine applicabile.",
        "security_measures": ["RBAC", "Cifratura", "Audit"],
        "processing_categories": ["Consultazione", "Aggregazione"],
        "risk_level": "MEDIUM", "dpia_required": False, "dpia_status": "NOT_REQUIRED",
        "next_review_at": "2027-08-01",
    }


def test_health_identity_catalog_and_deny_by_default(prototype):
    client, _ = prototype
    assert client.get("/health").json()["status"] == "ok"
    identities = client.get("/api/v1/dev/identities").json()
    assert len(identities) >= 8
    assert all(identity["id"] != "user-system" for identity in identities)
    assert client.get("/api/v1/applications").status_code == 401
    assert client.get("/api/v1/applications", headers=headers("user-1")).status_code == 200
    assert client.post("/api/v1/applications", headers=headers("user-1"), json={"code": "NO", "name": "Denied", "privacy": privacy_payload()}).status_code == 403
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
        "privacy": privacy_payload(),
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


def test_data_processing_single_approval_expands_to_application_grants(prototype):
    client, database = prototype
    catalog = client.get("/api/v1/data-processings", headers=headers("user-1"))
    assert catalog.status_code == 200
    processing = next(row for row in catalog.json() if row["id"] == "processing-customer-ops")
    detail = client.get(f"/api/v1/data-processings/{processing['id']}", headers=headers("user-1")).json()
    assert {app["id"] for app in detail["applications"]} == {"app-erp", "app-crm"}
    assert detail["roles"][0]["id"] == "processing-role-operator"

    response = client.post(
        "/api/v1/data-processing-requests",
        headers=headers("user-1"),
        json={
            "data_processing_id": processing["id"],
            "data_processing_role_id": "processing-role-operator",
            "target_employee_id": "emp-1",
            "general_reason": "AttivitÃ  operativa clienti sintetica",
            "organization_unit_ids": ["ou-alpha-it"],
            "purpose_ids": ["purpose-ops"],
            "answers_by_application": {
                "app-erp": {"businessReason": "Gestione ordini cliente", "highPrivilege": False},
                "app-crm": {"region": "Italia Nord"},
            },
            "submit": True,
        },
    )
    assert response.status_code == 201
    request = response.json()
    assert request["data_processing_snapshot"]["role"]["code"] == "OPERATOR"
    assert len(request["items"]) == 2

    conn = connect(database)
    assert conn.execute("SELECT count(*) FROM approval_steps WHERE item_id IN (SELECT id FROM access_request_items WHERE request_id=?)", (request["id"],)).fetchone()[0] == 0
    assert conn.execute("SELECT count(*) FROM data_processing_approval_steps WHERE request_id=?", (request["id"],)).fetchone()[0] == 1
    conn.close()

    approval = next(row for row in client.get("/api/v1/approvals", headers=headers("user-4")).json() if row["request_id"] == request["id"])
    assert approval["approval_type"] == "DATA_PROCESSING_ACCESS_APPROVAL"
    approved = client.post(
        f"/api/v1/approvals/{approval['id']}/decision",
        headers=headers("user-4"),
        json={"decision": "APPROVE", "note": "Ruolo coerente con il trattamento", "expected_item_version": approval["item_version"]},
    )
    assert approved.status_code == 200
    erp_item = next(item for item in approved.json()["items"] if item["application_id"] == "app-erp")
    execution = next(row for row in client.get("/api/v1/technical-executions", headers=headers("user-3")).json() if row["item_id"] == erp_item["id"])
    completed = client.post(
        f"/api/v1/technical-executions/{execution['id']}/complete",
        headers=headers("user-3"), json={"success": True, "notes": "Verifica bundle completata"},
    )
    assert completed.status_code == 200 and completed.json()["status"] == "COMPLETED"
    grants = client.get("/api/v1/grants?employee_id=emp-1", headers=headers("user-1")).json()
    processing_grants = [grant for grant in grants if grant["data_processing_id"] == processing["id"]]
    assert {grant["application_id"] for grant in processing_grants} == {"app-erp", "app-crm"}


def test_functional_admin_can_define_data_processing_mapping(prototype):
    client, _ = prototype
    payload = {
        "code": "REPORTING_BUNDLE",
        "name": "Reporting direzionale",
        "description": "Bundle autorizzativo sintetico per la reportistica.",
        "operational_owner_user_id": "user-4",
        "delegate_user_ids": ["user-2"],
        "application_ids": ["app-dwh"],
        "roles": [{
            "code": "ANALYST",
            "name": "Analista",
            "application_roles": [{"application_id": "app-dwh", "application_role_ids": ["role-dwh-read"]}],
        }],
        "register": register_payload(),
    }
    denied = client.post("/api/v1/data-processings", headers=headers("user-1"), json=payload)
    assert denied.status_code == 403
    created = client.post("/api/v1/data-processings", headers=headers("user-functional-admin"), json=payload)
    assert created.status_code == 201
    assert created.json()["roles"][0]["application_roles"][0]["application_role_id"] == "role-dwh-read"


def test_access_profile_is_granthub_owned_and_can_be_linked_to_conformia(prototype):
    client, _ = prototype
    group = client.post(
        "/api/v1/application-groups", headers=headers("user-functional-admin"),
        json={
            "code": "REPORTING", "name": "Piattaforme reporting", "application_ids": ["app-dwh"],
            "profiles": [{
                "code": "READER", "name": "Lettore reporting",
                "application_roles": [{"application_id": "app-dwh", "application_role_ids": ["role-dwh-read"]}],
            }],
        },
    )
    assert group.status_code == 201
    profile_id = group.json()["profiles"][0]["id"]
    processing = client.post(
        "/api/v1/data-processings", headers=headers("user-functional-admin"),
        json={
            "code": "REPORTING_GDPR", "name": "Reporting del personale",
            "description": "Trattamento Conformia collegato a un profilo GrantHub.",
            "operational_owner_user_id": "user-4", "access_profile_ids": [profile_id],
            "register": register_payload(),
        },
    )
    assert processing.status_code == 201
    assert processing.json()["access_profiles"][0]["id"] == profile_id
    assert processing.json()["roles"] == []
    request = client.post(
        "/api/v1/data-processing-requests", headers=headers("user-1"),
        json={
            "data_processing_id": processing.json()["id"], "access_profile_id": profile_id,
            "target_employee_id": "emp-1", "general_reason": "Reporting autorizzato",
            "answers_by_application": {"app-dwh": {"reportPurpose": "Controllo direzionale"}}, "submit": True,
        },
    )
    assert request.status_code == 201
    assert request.json()["access_profile_snapshot"]["id"] == profile_id
    approval = next(row for row in client.get("/api/v1/approvals", headers=headers("user-4")).json() if row["request_id"] == request.json()["id"])
    approved = client.post(
        f"/api/v1/approvals/{approval['id']}/decision", headers=headers("user-4"),
        json={"decision": "APPROVE", "note": "Profilo coerente", "expected_item_version": approval["item_version"]},
    )
    assert approved.status_code == 200


def test_processing_register_is_versioned_scoped_and_exportable(prototype):
    client, _ = prototype
    records = client.get("/api/v1/processing-register", headers=headers("user-functional-admin"))
    assert records.status_code == 200 and records.json()[0]["record_number"] == "ROPA-2026-0001"
    record_id = records.json()[0]["id"]
    detail = client.get(f"/api/v1/processing-register/{record_id}", headers=headers("user-4"))
    assert detail.status_code == 200
    assert {app["code"] for app in detail.json()["applications"]} == {"ERP", "CRM"}
    assert all(app["privacy"] for app in detail.json()["applications"])
    assert client.get(f"/api/v1/processing-register/{record_id}", headers=headers("user-1")).status_code == 403

    update = register_payload() | {
        "status": "PUBLISHED", "expected_version": 1, "change_reason": "Riesame annuale sintetico",
        "purposes": ["Gestione operativa dei rapporti con i clienti", "Assistenza clienti"],
    }
    updated = client.put(f"/api/v1/processing-register/{record_id}", headers=headers("user-4"), json=update)
    assert updated.status_code == 200 and updated.json()["version"] == 2
    assert updated.json()["last_reviewed_at"]
    assert len(updated.json()["versions"]) == 2
    conflict = client.put(f"/api/v1/processing-register/{record_id}", headers=headers("user-4"), json=update)
    assert conflict.status_code == 409
    exported = client.get("/api/v1/processing-register/export", headers=headers("user-auditor"))
    assert exported.status_code == 200 and "ROPA-2026-0001" in exported.text


def test_legacy_processing_can_receive_a_register_record(prototype):
    client, database = prototype
    conn = connect(database)
    conn.execute("DELETE FROM processing_register_versions WHERE processing_register_record_id='register-customer-ops'")
    conn.execute("DELETE FROM processing_register_records WHERE id='register-customer-ops'")
    conn.commit()
    conn.close()
    created = client.post(
        "/api/v1/processing-register", headers=headers("user-4"),
        json={"data_processing_id": "processing-customer-ops"} | register_payload(),
    )
    assert created.status_code == 201
    assert created.json()["record_number"].startswith("ROPA-")


def test_software_registration_requires_complete_privacy_profile(prototype):
    client, _ = prototype
    payload = {
        "code": "NO_PRIVACY", "name": "Software incompleto", "provisioning_mode": "MANUAL",
        "roles": [{"code": "USER", "name": "Utente"}],
    }
    missing = client.post("/api/v1/applications", headers=headers("user-functional-admin"), json=payload)
    assert missing.status_code == 422
    payload["privacy"] = privacy_payload() | {"security_measures": []}
    incomplete = client.post("/api/v1/applications", headers=headers("user-functional-admin"), json=payload)
    assert incomplete.status_code == 422


def test_grants_only_installation_does_not_require_or_expose_gdpr_data(tmp_path: Path):
    database = tmp_path / "grants-only.sqlite3"
    conn = connect(str(database)); migrate(conn); load(conn); conn.close()
    client = TestClient(create_app(db_path=str(database), enabled_modules="grants"))

    configuration = client.get("/api/v1/modules").json()
    assert {module["id"]: module["enabled"] for module in configuration["modules"]} == {
        "grants": True, "conformia": False,
    }
    payload = {
        "code": "GRANTS_ONLY", "name": "Solo abilitazioni", "provisioning_mode": "MANUAL",
        "roles": [{"code": "USER", "name": "Utente"}],
    }
    created = client.post("/api/v1/applications", headers=headers("user-functional-admin"), json=payload)
    assert created.status_code == 201
    assert "privacy" not in created.json()
    assert "privacy_profile_complete" not in created.json()
    request = client.post("/api/v1/requests", headers=headers("user-1"), json=request_payload())
    assert request.status_code == 201
    conn = connect(str(database))
    approval_types = {row[0] for row in conn.execute(
        "SELECT approval_type FROM approval_steps WHERE item_id IN (SELECT id FROM access_request_items WHERE request_id=?)",
        (request.json()["id"],),
    )}
    conn.close()
    assert "DATA_PROCESSING_APPROVAL" not in approval_types
    groups = client.get("/api/v1/application-groups", headers=headers("user-1"))
    assert groups.status_code == 200
    profile_request = client.post(
        "/api/v1/access-profile-requests", headers=headers("user-1"),
        json={
            "access_profile_id": "profile-customer-operator", "target_employee_id": "emp-1",
            "general_reason": "Attività operativa sul gruppo applicativo",
            "organization_unit_ids": ["ou-alpha-it"],
            "answers_by_application": {
                "app-erp": {"businessReason": "Gestione clienti", "highPrivilege": False},
                "app-crm": {"region": "Italia Nord"},
            },
            "submit": True,
        },
    )
    assert profile_request.status_code == 201
    assert profile_request.json()["data_processing_id"] is None
    assert profile_request.json()["access_profile_snapshot"]["code"] == "OPERATOR"
    assert {item["application_id"] for item in profile_request.json()["items"]} == {"app-erp", "app-crm"}
    disabled = client.get("/api/v1/data-processings", headers=headers("user-functional-admin"))
    assert disabled.status_code == 404
    assert disabled.json()["detail"]["code"] == "MODULE_DISABLED"


def test_conformia_can_run_without_grant_workflows(tmp_path: Path):
    database = tmp_path / "conformia-only.sqlite3"
    conn = connect(str(database)); migrate(conn); load(conn); conn.close()
    client = TestClient(create_app(db_path=str(database), enabled_modules="conformia"))

    configuration = client.get("/api/v1/modules").json()
    assert configuration["integration"]["native"] is False
    assert client.get("/api/v1/dashboard", headers=headers("user-functional-admin")).status_code == 404
    assert client.get("/api/v1/data-processings", headers=headers("user-functional-admin")).status_code == 200
    missing_privacy = client.post(
        "/api/v1/applications", headers=headers("user-functional-admin"),
        json={"code": "NO_PROFILE", "name": "Profilo mancante"},
    )
    assert missing_privacy.status_code == 422
    created = client.post(
        "/api/v1/applications", headers=headers("user-functional-admin"),
        json={"code": "CONFORMIA_APP", "name": "Inventario privacy", "privacy": privacy_payload()},
    )
    assert created.status_code == 201
    assert created.json()["privacy"]["processes_personal_data"] is True
    processing = client.post(
        "/api/v1/data-processings", headers=headers("user-functional-admin"),
        json={
            "code": "INDEPENDENT", "name": "Trattamento autonomo",
            "description": "Trattamento documentato senza dipendenze dai grant.",
            "operational_owner_user_id": "user-4", "register": register_payload(),
        },
    )
    assert processing.status_code == 201
    assert processing.json()["applications"] == []
    assert processing.json()["roles"] == []
    conn = connect(str(database))
    assert conn.execute(
        "SELECT count(*) FROM application_workflows WHERE application_id=?", (created.json()["id"],)
    ).fetchone()[0] == 0
    conn.close()
