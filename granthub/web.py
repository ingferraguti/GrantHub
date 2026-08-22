from __future__ import annotations

import os
import sqlite3
import uuid
from pathlib import Path
from typing import Annotated, Any

from fastapi import Body, Depends, FastAPI, Header, HTTPException, Query, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field

from granthub.adapters import LocalAttachmentStorageAdapter
from granthub.db import connect, migrate
from granthub.modules import CONFORMIA, GRANTS, ModuleRegistry
from granthub.repository import insert, seed_security_catalog
from granthub.security import AuthError, AuthorizationService, authenticate_bearer
from granthub.services import AccessProfileCatalogService, CatalogService, DataProcessingCatalogService, DomainError, LifecycleAdapters, LifecycleService, ProcessingRegisterService, functional_audit


class RoleInput(BaseModel):
    code: str
    name: str
    description: str | None = None
    privilege_level: str = "LOW"
    max_duration_days: int | None = None


class FormFieldInput(BaseModel):
    key: str
    label: str
    type: str = "TEXT"
    required: bool = False
    read_only: bool = False
    help_text: str | None = None
    options: dict = Field(default_factory=dict)
    validation: dict = Field(default_factory=dict)
    visibility: dict = Field(default_factory=dict)
    data_source: str | None = None


class ApplicationPrivacyInput(BaseModel):
    processes_personal_data: bool
    data_subject_categories: list[str] = Field(default_factory=list)
    personal_data_categories: list[str] = Field(default_factory=list)
    special_category_data: bool = False
    criminal_offence_data: bool = False
    recipient_categories: list[str] = Field(default_factory=list)
    hosting_locations: list[str] = Field(default_factory=list)
    transfers_outside_eea: bool = False
    transfer_countries: list[str] = Field(default_factory=list)
    transfer_safeguards: str | None = None
    retention_policy: str | None = None
    security_measures: list[str] = Field(default_factory=list)
    supplier_name: str | None = None
    supplier_role: str | None = "NONE"
    article_28_agreement_reference: str | None = None
    privacy_contact: str | None = None


class ApplicationInput(BaseModel):
    code: str
    name: str
    description: str | None = None
    category: str | None = None
    criticality_level: str = "MEDIUM"
    status: str = "ACTIVE"
    provisioning_mode: str = "MANUAL"
    requires_data_owner_validation: bool = False
    requires_application_owner_validation: bool = False
    requires_digital_signature: bool = False
    allows_temporary_grants: bool = False
    integration_key: str | None = None
    roles: list[RoleInput] = Field(default_factory=list)
    fields: list[FormFieldInput] = Field(default_factory=list)
    workflow: list[dict] | None = None
    privacy: ApplicationPrivacyInput | None = None


class RequestItemInput(BaseModel):
    application_id: str
    role_ids: list[str]
    organization_unit_ids: list[str] = Field(default_factory=list)
    purpose_ids: list[str] = Field(default_factory=list)
    specific_reason: str | None = None
    valid_from: str | None = None
    expires_at: str | None = None
    answers: dict[str, Any] = Field(default_factory=dict)


class RequestInput(BaseModel):
    target_employee_id: str | None = None
    general_reason: str | None = None
    items: list[RequestItemInput]
    submit: bool = False


class DataProcessingRoleMappingInput(BaseModel):
    application_id: str
    application_role_ids: list[str]


class DataProcessingRoleInput(BaseModel):
    code: str
    name: str
    description: str | None = None
    application_roles: list[DataProcessingRoleMappingInput] = Field(default_factory=list)


class AccessProfileInput(BaseModel):
    code: str
    name: str
    description: str | None = None
    application_roles: list[DataProcessingRoleMappingInput]


class ApplicationGroupInput(BaseModel):
    code: str
    name: str
    description: str | None = None
    owner_user_id: str | None = None
    application_ids: list[str]
    profiles: list[AccessProfileInput]
    status: str = "ACTIVE"


class DataProcessingInput(BaseModel):
    model_config = ConfigDict(populate_by_name=True)
    code: str
    name: str
    description: str
    operational_owner_user_id: str
    delegate_user_ids: list[str] = Field(default_factory=list)
    application_ids: list[str] = Field(default_factory=list)
    roles: list[DataProcessingRoleInput] = Field(default_factory=list)
    access_profile_ids: list[str] = Field(default_factory=list)
    status: str = "ACTIVE"
    register_record: "ProcessingRegisterInput" = Field(alias="register")


class ProcessingRegisterInput(BaseModel):
    record_role: str = "CONTROLLER"
    status: str = "DRAFT"
    controller_name: str
    controller_contact: str
    joint_controllers: list[str] = Field(default_factory=list)
    representative_contact: str | None = None
    dpo_contact: str | None = None
    purposes: list[str]
    legal_bases: list[str]
    data_subject_categories: list[str]
    personal_data_categories: list[str]
    special_category_conditions: list[str] = Field(default_factory=list)
    recipient_categories: list[str] = Field(default_factory=list)
    third_country_transfers: list[str] = Field(default_factory=list)
    erasure_time_limits: str
    security_measures: list[str]
    processing_categories: list[str] = Field(default_factory=list)
    dpia_required: bool = False
    dpia_status: str = "NOT_REQUIRED"
    dpia_reference: str | None = None
    risk_level: str = "MEDIUM"
    notes: str | None = None
    next_review_at: str | None = None


class ProcessingRegisterUpdate(ProcessingRegisterInput):
    expected_version: int
    change_reason: str


class ProcessingRegisterCreate(ProcessingRegisterInput):
    data_processing_id: str


DataProcessingInput.model_rebuild()


class DataProcessingRequestInput(BaseModel):
    data_processing_id: str
    access_profile_id: str | None = None
    data_processing_role_id: str | None = None
    target_employee_id: str | None = None
    general_reason: str | None = None
    organization_unit_ids: list[str] = Field(default_factory=list)
    purpose_ids: list[str] = Field(default_factory=list)
    valid_from: str | None = None
    expires_at: str | None = None
    answers_by_application: dict[str, dict[str, Any]] = Field(default_factory=dict)
    submit: bool = False


class AccessProfileRequestInput(BaseModel):
    access_profile_id: str
    target_employee_id: str | None = None
    general_reason: str | None = None
    organization_unit_ids: list[str] = Field(default_factory=list)
    purpose_ids: list[str] = Field(default_factory=list)
    valid_from: str | None = None
    expires_at: str | None = None
    answers_by_application: dict[str, dict[str, Any]] = Field(default_factory=dict)
    submit: bool = False


class ApprovalDecision(BaseModel):
    decision: str
    note: str | None = None
    expected_item_version: int


class ItemResubmission(BaseModel):
    answers: dict[str, Any]
    expected_item_version: int


class ExecutionCompletion(BaseModel):
    success: bool
    notes: str | None = None


class RetryInput(BaseModel):
    fallback_to_manual: bool = False


class RevocationInput(BaseModel):
    reason: str


def create_app(*, db_path: str | None = None, adapters: LifecycleAdapters | None = None, enabled_modules: str | list[str] | tuple[str, ...] | None = None) -> FastAPI:
    database = db_path or os.getenv("GRANTHUB_DB_PATH", "granthub_dev.sqlite3")
    modules = ModuleRegistry.parse(enabled_modules if enabled_modules is not None else os.getenv("GRANTHUB_MODULES"))
    shared_adapters = adapters or LifecycleAdapters()
    attachment_storage = LocalAttachmentStorageAdapter(os.getenv("GRANTHUB_ATTACHMENT_PATH", ".granthub-attachments"))

    bootstrap = connect(database)
    migrate(bootstrap)
    seed_security_catalog(bootstrap)
    bootstrap.close()

    app = FastAPI(
        title="GrantHub API",
        version="0.2.0",
        description="API del prototipo per il governo delle abilitazioni applicative.",
    )
    app.state.db_path = database
    app.state.adapters = shared_adapters
    app.state.modules = modules
    app.add_middleware(
        CORSMiddleware,
        allow_origins=[origin.strip() for origin in os.getenv("GRANTHUB_CORS_ORIGINS", "http://localhost:5173").split(",")],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
        expose_headers=["X-Correlation-ID"],
    )

    @app.middleware("http")
    async def correlation_middleware(request: Request, call_next):
        correlation_id = request.headers.get("X-Correlation-ID") or str(uuid.uuid4())
        request.state.correlation_id = correlation_id
        response = await call_next(request)
        response.headers["X-Correlation-ID"] = correlation_id
        return response

    @app.exception_handler(DomainError)
    async def domain_error_handler(request: Request, exc: DomainError):
        return JSONResponse(status_code=exc.status_code, content={"code": exc.code, "message": str(exc), "correlation_id": request.state.correlation_id})

    @app.exception_handler(sqlite3.IntegrityError)
    async def integrity_error_handler(request: Request, exc: sqlite3.IntegrityError):
        return JSONResponse(status_code=409, content={"code": "DATA_CONFLICT", "message": "Operazione non completata per un conflitto sui dati.", "correlation_id": request.state.correlation_id})

    def get_conn():
        conn = connect(app.state.db_path)
        try:
            yield conn
        finally:
            conn.close()

    def actor(
        conn=Depends(get_conn),
        authorization: Annotated[str | None, Header()] = None,
        x_granthub_user: Annotated[str | None, Header()] = None,
    ):
        if authorization and authorization.startswith("Bearer "):
            try:
                return authenticate_bearer(conn, authorization[7:])
            except AuthError as exc:
                raise HTTPException(status_code=401, detail={"code": "UNAUTHORIZED", "message": "Identità non valida."}) from exc
        if x_granthub_user and os.getenv("GRANTHUB_ENV", "development") != "production":
            user = conn.execute("SELECT * FROM users WHERE id=? AND account_status='ACTIVE' AND is_interactive_login_allowed=1", (x_granthub_user,)).fetchone()
            if user:
                return user
        raise HTTPException(status_code=401, detail={"code": "UNAUTHORIZED", "message": "Autenticazione richiesta."})

    def lifecycle(conn=Depends(get_conn)) -> LifecycleService:
        return LifecycleService(conn, app.state.adapters, conformia_enabled=modules.enabled(CONFORMIA))

    def require_modules(*module_ids: str):
        def dependency():
            missing = [module_id for module_id in module_ids if not modules.enabled(module_id)]
            if missing:
                names = ", ".join(CATALOG_MODULE_NAME[module_id] for module_id in missing)
                raise HTTPException(
                    status_code=404,
                    detail={"code": "MODULE_DISABLED", "message": f"Modulo non attivo in questa installazione: {names}."},
                )
        return dependency

    CATALOG_MODULE_NAME = {GRANTS: "GrantHub", CONFORMIA: "Conformia"}
    grants_required = require_modules(GRANTS)
    conformia_required = require_modules(CONFORMIA)
    integration_required = require_modules(GRANTS, CONFORMIA)

    @app.get("/health", tags=["system"])
    def health():
        return {"status": "ok", "service": "granthub", "version": app.version, **modules.payload()}

    @app.get("/api/v1/modules", tags=["system"])
    def product_modules():
        return modules.payload()

    @app.get("/api/v1/dev/identities", tags=["development"])
    def development_identities(conn=Depends(get_conn)):
        if os.getenv("GRANTHUB_ENV", "development") == "production":
            raise HTTPException(status_code=404)
        return [dict(row) for row in conn.execute(
            """SELECT u.id,u.username,COALESCE(u.display_name,u.username) display_name,u.email,group_concat(DISTINCT sr.code) roles
               FROM users u LEFT JOIN user_role_assignments ura ON ura.user_id=u.id AND ura.status='ACTIVE'
               LEFT JOIN system_roles sr ON sr.id=ura.role_id
               WHERE u.account_status='ACTIVE' AND u.is_interactive_login_allowed=1
               GROUP BY u.id ORDER BY u.display_name,u.username"""
        )]

    @app.get("/api/v1/me", tags=["identity"])
    def me(current=Depends(actor), conn=Depends(get_conn)):
        authz = AuthorizationService(conn)
        return {"id": current["id"], "username": current["username"], "display_name": current["display_name"] or current["username"], "email": current["email"], "employee_profile_id": current["employee_profile_id"], "permissions": authz.permissions(current["id"]), "scopes": [{"type": s["scope_type"], "entity_id": s["entity_id"], "role": s["role_code"]} for s in authz.scopes(current["id"])]}

    @app.get("/api/v1/dashboard", tags=["dashboard"], dependencies=[Depends(grants_required)])
    def dashboard(current=Depends(actor), svc: LifecycleService = Depends(lifecycle)):
        return svc.dashboard(current["id"])

    @app.get("/api/v1/applications", tags=["applications"])
    def applications(include_inactive: bool = False, current=Depends(actor), conn=Depends(get_conn)):
        return CatalogService(conn, grants_enabled=modules.enabled(GRANTS), conformia_enabled=modules.enabled(CONFORMIA)).list_applications(current["id"], include_inactive=include_inactive)

    @app.get("/api/v1/applications/{application_id}", tags=["applications"])
    def application(application_id: str, current=Depends(actor), conn=Depends(get_conn)):
        return CatalogService(conn, grants_enabled=modules.enabled(GRANTS), conformia_enabled=modules.enabled(CONFORMIA)).get_application(current["id"], application_id)

    @app.post("/api/v1/applications", status_code=201, tags=["applications"])
    def create_application(payload: ApplicationInput, request: Request, current=Depends(actor), conn=Depends(get_conn)):
        return CatalogService(conn, grants_enabled=modules.enabled(GRANTS), conformia_enabled=modules.enabled(CONFORMIA)).create_application(current["id"], payload.model_dump(), correlation_id=request.state.correlation_id)

    @app.put("/api/v1/applications/{application_id}/configuration", tags=["applications"])
    def publish_application(application_id: str, payload: ApplicationInput, request: Request, expected_version: int = Query(..., ge=1), current=Depends(actor), conn=Depends(get_conn)):
        return CatalogService(conn, grants_enabled=modules.enabled(GRANTS), conformia_enabled=modules.enabled(CONFORMIA)).publish_configuration(current["id"], application_id, payload.model_dump(), expected_version=expected_version, correlation_id=request.state.correlation_id)

    @app.get("/api/v1/application-groups", tags=["access-profiles"], dependencies=[Depends(grants_required)])
    def application_groups(include_inactive: bool = False, current=Depends(actor), conn=Depends(get_conn)):
        return AccessProfileCatalogService(conn).list_groups(current["id"], include_inactive=include_inactive)

    @app.get("/api/v1/application-groups/{group_id}", tags=["access-profiles"], dependencies=[Depends(grants_required)])
    def application_group(group_id: str, current=Depends(actor), conn=Depends(get_conn)):
        return AccessProfileCatalogService(conn).get_group(current["id"], group_id)

    @app.post("/api/v1/application-groups", status_code=201, tags=["access-profiles"], dependencies=[Depends(grants_required)])
    def create_application_group(payload: ApplicationGroupInput, request: Request, current=Depends(actor), conn=Depends(get_conn)):
        return AccessProfileCatalogService(conn).create_group(current["id"], payload.model_dump(), correlation_id=request.state.correlation_id)

    @app.get("/api/v1/data-processings", tags=["data-processings"], dependencies=[Depends(conformia_required)])
    def data_processings(include_inactive: bool = False, current=Depends(actor), conn=Depends(get_conn)):
        return DataProcessingCatalogService(conn, grants_enabled=modules.enabled(GRANTS)).list(current["id"], include_inactive=include_inactive)

    @app.get("/api/v1/data-processings/{processing_id}", tags=["data-processings"], dependencies=[Depends(conformia_required)])
    def data_processing(processing_id: str, current=Depends(actor), conn=Depends(get_conn)):
        return DataProcessingCatalogService(conn, grants_enabled=modules.enabled(GRANTS)).get(current["id"], processing_id)

    @app.post("/api/v1/data-processings", status_code=201, tags=["data-processings"], dependencies=[Depends(conformia_required)])
    def create_data_processing(payload: DataProcessingInput, request: Request, current=Depends(actor), conn=Depends(get_conn)):
        return DataProcessingCatalogService(conn, grants_enabled=modules.enabled(GRANTS)).create(current["id"], payload.model_dump(), correlation_id=request.state.correlation_id)

    @app.get("/api/v1/processing-register", tags=["processing-register"], dependencies=[Depends(conformia_required)])
    def processing_register(status: str | None = None, q: str = "", current=Depends(actor), conn=Depends(get_conn)):
        return ProcessingRegisterService(conn).list(current["id"], status=status, query=q)

    @app.post("/api/v1/processing-register", status_code=201, tags=["processing-register"], dependencies=[Depends(conformia_required)])
    def create_processing_register(payload: ProcessingRegisterCreate, request: Request, current=Depends(actor), conn=Depends(get_conn)):
        data = payload.model_dump()
        processing_id = data.pop("data_processing_id")
        return ProcessingRegisterService(conn).create_for_processing(
            current["id"], processing_id, data, correlation_id=request.state.correlation_id
        )

    @app.get("/api/v1/processing-register/export", response_class=PlainTextResponse, tags=["processing-register"], dependencies=[Depends(conformia_required)])
    def processing_register_export(current=Depends(actor), conn=Depends(get_conn)):
        return PlainTextResponse(
            ProcessingRegisterService(conn).csv_export(current["id"]), media_type="text/csv",
            headers={"Content-Disposition": "attachment; filename=registro-trattamenti.csv"},
        )

    @app.get("/api/v1/processing-register/{record_id}", tags=["processing-register"], dependencies=[Depends(conformia_required)])
    def processing_register_detail(record_id: str, current=Depends(actor), conn=Depends(get_conn)):
        return ProcessingRegisterService(conn).get(current["id"], record_id)

    @app.put("/api/v1/processing-register/{record_id}", tags=["processing-register"], dependencies=[Depends(conformia_required)])
    def update_processing_register(record_id: str, payload: ProcessingRegisterUpdate, request: Request, current=Depends(actor), conn=Depends(get_conn)):
        return ProcessingRegisterService(conn).update(current["id"], record_id, payload.model_dump(), correlation_id=request.state.correlation_id)

    @app.get("/api/v1/employees", tags=["employees"])
    def employees(q: str = "", current=Depends(actor), svc: LifecycleService = Depends(lifecycle)):
        return svc.employees(current["id"], q)

    @app.get("/api/v1/reference-data", tags=["applications"])
    def reference_data(current=Depends(actor), conn=Depends(get_conn)):
        if not AuthorizationService(conn).has_permission(current["id"], "application.read"):
            raise HTTPException(status_code=403)
        return {
            "organization_units": [dict(r) for r in conn.execute("SELECT id,code,name,company,parent_id FROM organization_units WHERE is_active=1 ORDER BY name")],
            "purposes": [dict(r) for r in conn.execute("SELECT id,code,name,description FROM data_processing_purposes WHERE status='ACTIVE' ORDER BY name")] if modules.enabled(CONFORMIA) else [],
        }

    @app.post("/api/v1/requests", status_code=201, tags=["requests"], dependencies=[Depends(grants_required)])
    def create_request(payload: RequestInput, request: Request, current=Depends(actor), svc: LifecycleService = Depends(lifecycle)):
        return svc.create_request(current["id"], payload.model_dump(), correlation_id=request.state.correlation_id)

    @app.post("/api/v1/data-processing-requests", status_code=201, tags=["requests", "data-processings"], dependencies=[Depends(integration_required)])
    def create_data_processing_request(payload: DataProcessingRequestInput, request: Request, current=Depends(actor), svc: LifecycleService = Depends(lifecycle)):
        return svc.create_data_processing_request(current["id"], payload.model_dump(), correlation_id=request.state.correlation_id)

    @app.post("/api/v1/access-profile-requests", status_code=201, tags=["requests", "access-profiles"], dependencies=[Depends(grants_required)])
    def create_access_profile_request(payload: AccessProfileRequestInput, request: Request, current=Depends(actor), svc: LifecycleService = Depends(lifecycle)):
        return svc.create_access_profile_request(current["id"], payload.model_dump(), correlation_id=request.state.correlation_id)

    @app.post("/api/v1/requests/{request_id}/submit", tags=["requests"], dependencies=[Depends(grants_required)])
    def submit_request(request_id: str, request: Request, expected_version: int = Query(..., ge=1), current=Depends(actor), svc: LifecycleService = Depends(lifecycle)):
        return svc.submit_request(current["id"], request_id, expected_version=expected_version, correlation_id=request.state.correlation_id)

    @app.get("/api/v1/requests", tags=["requests"], dependencies=[Depends(grants_required)])
    def requests(current=Depends(actor), svc: LifecycleService = Depends(lifecycle), status: str | None = None, application_id: str | None = None, q: str = "", date_from: str | None = None, date_to: str | None = None, page: int = Query(1, ge=1), page_size: int = Query(25, ge=1, le=100)):
        return svc.list_requests(current["id"], status=status, application_id=application_id, query=q, date_from=date_from, date_to=date_to, page=page, page_size=page_size)

    @app.get("/api/v1/requests/{request_id}", tags=["requests"], dependencies=[Depends(grants_required)])
    def request_detail(request_id: str, current=Depends(actor), svc: LifecycleService = Depends(lifecycle)):
        return svc.request_detail(current["id"], request_id)

    @app.post("/api/v1/request-items/{item_id}/resubmit", tags=["requests"], dependencies=[Depends(grants_required)])
    def resubmit_item(item_id: str, payload: ItemResubmission, request: Request, current=Depends(actor), svc: LifecycleService = Depends(lifecycle)):
        return svc.resubmit_item(current["id"], item_id, answers=payload.answers, expected_item_version=payload.expected_item_version, correlation_id=request.state.correlation_id)

    @app.get("/api/v1/approvals", tags=["approvals"], dependencies=[Depends(grants_required)])
    def approvals(current=Depends(actor), svc: LifecycleService = Depends(lifecycle)):
        return svc.approval_queue(current["id"])

    @app.post("/api/v1/approvals/{step_id}/decision", tags=["approvals"], dependencies=[Depends(grants_required)])
    def decide(step_id: str, payload: ApprovalDecision, request: Request, current=Depends(actor), svc: LifecycleService = Depends(lifecycle)):
        return svc.decide_approval(current["id"], step_id, decision=payload.decision, note=payload.note, expected_item_version=payload.expected_item_version, correlation_id=request.state.correlation_id)

    @app.get("/api/v1/technical-executions", tags=["technical-executions"], dependencies=[Depends(grants_required)])
    def technical_executions(current=Depends(actor), svc: LifecycleService = Depends(lifecycle)):
        return svc.technical_queue(current["id"])

    @app.post("/api/v1/technical-executions/{execution_id}/take", tags=["technical-executions"], dependencies=[Depends(grants_required)])
    def take_execution(execution_id: str, request: Request, current=Depends(actor), svc: LifecycleService = Depends(lifecycle)):
        return svc.take_execution(current["id"], execution_id, correlation_id=request.state.correlation_id)

    @app.post("/api/v1/technical-executions/{execution_id}/complete", tags=["technical-executions"], dependencies=[Depends(grants_required)])
    def complete_execution(execution_id: str, payload: ExecutionCompletion, request: Request, current=Depends(actor), svc: LifecycleService = Depends(lifecycle)):
        return svc.complete_execution(current["id"], execution_id, success=payload.success, notes=payload.notes, correlation_id=request.state.correlation_id)

    @app.post("/api/v1/technical-executions/{execution_id}/retry", tags=["technical-executions"], dependencies=[Depends(grants_required)])
    def retry_execution(execution_id: str, payload: RetryInput, request: Request, current=Depends(actor), svc: LifecycleService = Depends(lifecycle)):
        return svc.retry_automatic_execution(current["id"], execution_id, fallback_to_manual=payload.fallback_to_manual, correlation_id=request.state.correlation_id)

    @app.get("/api/v1/grants", tags=["grants"], dependencies=[Depends(grants_required)])
    def grants(status: str | None = None, employee_id: str | None = None, application_id: str | None = None, current=Depends(actor), svc: LifecycleService = Depends(lifecycle)):
        return svc.list_grants(current["id"], status=status, employee_id=employee_id, application_id=application_id)

    @app.post("/api/v1/grants/{grant_id}/revocations", status_code=201, tags=["revocations"], dependencies=[Depends(grants_required)])
    def revoke(grant_id: str, payload: RevocationInput, request: Request, current=Depends(actor), svc: LifecycleService = Depends(lifecycle)):
        return svc.revoke_grant(current["id"], grant_id, reason=payload.reason, correlation_id=request.state.correlation_id)

    @app.post("/api/v1/jobs/terminations", tags=["jobs"], dependencies=[Depends(grants_required)])
    def termination_job(request: Request, current=Depends(actor), svc: LifecycleService = Depends(lifecycle)):
        return svc.run_termination_job(current["id"], correlation_id=request.state.correlation_id)

    @app.post("/api/v1/jobs/expirations", tags=["jobs"], dependencies=[Depends(grants_required)])
    def expiration_job(request: Request, current=Depends(actor), svc: LifecycleService = Depends(lifecycle)):
        return svc.run_expiration_job(current["id"], correlation_id=request.state.correlation_id)

    @app.get("/api/v1/notifications", tags=["notifications"], dependencies=[Depends(grants_required)])
    def notifications(unread_only: bool = False, current=Depends(actor), svc: LifecycleService = Depends(lifecycle)):
        return svc.notifications(current["id"], unread_only=unread_only)

    @app.post("/api/v1/notifications/{notification_id}/read", status_code=204, tags=["notifications"], dependencies=[Depends(grants_required)])
    def read_notification(notification_id: str, current=Depends(actor), svc: LifecycleService = Depends(lifecycle)):
        svc.mark_notification_read(current["id"], notification_id)
        return Response(status_code=204)

    @app.post("/api/v1/requests/{request_id}/attachments", status_code=201, tags=["attachments"], dependencies=[Depends(grants_required)])
    def upload_attachment(request_id: str, request: Request, filename: str, content: Annotated[bytes, Body(media_type="application/octet-stream")], current=Depends(actor), conn=Depends(get_conn)):
        svc = LifecycleService(conn, app.state.adapters, conformia_enabled=modules.enabled(CONFORMIA))
        svc.request_detail(current["id"], request_id, audit_read=False)
        stored = attachment_storage.store(content=content, filename=filename, content_type=request.headers.get("content-type"))
        attachment_id = insert(conn, "attachments", owner_entity_type="AccessRequest", owner_entity_id=request_id, original_file_name_sanitized=stored["safe_name"], storage_key=stored["storage_key"], declared_mime_type=request.headers.get("content-type"), detected_mime_type=stored["detected_mime_type"], size_bytes=stored["size_bytes"], content_hash=stored["content_hash"], uploaded_by_user_id=current["id"], antivirus_scan_status=stored["antivirus_scan_status"], sensitivity_level="INTERNAL")
        functional_audit(conn, "ATTACHMENT_UPLOADED", "Attachment", attachment_id, actor_id=current["id"], correlation_id=request.state.correlation_id)
        conn.commit()
        return {"id": attachment_id, "filename": stored["safe_name"], "size": stored["size_bytes"], "scan_status": stored["antivirus_scan_status"]}

    @app.get("/api/v1/audit", tags=["audit"])
    def audit(q: str = "", outcome: str | None = None, current=Depends(actor), svc: LifecycleService = Depends(lifecycle)):
        return svc.audit_logs(current["id"], query=q, outcome=outcome)

    @app.get("/api/v1/audit/export", response_class=PlainTextResponse, tags=["audit"])
    def audit_export(current=Depends(actor), svc: LifecycleService = Depends(lifecycle)):
        return PlainTextResponse(svc.audit_csv(current["id"]), media_type="text/csv", headers={"Content-Disposition": "attachment; filename=granthub-audit.csv"})

    @app.get("/api/v1/reports/summary", tags=["reports"], dependencies=[Depends(grants_required)])
    def reports(current=Depends(actor), svc: LifecycleService = Depends(lifecycle)):
        return svc.report_summary(current["id"])

    frontend_dist = Path(__file__).resolve().parents[1] / "frontend" / "dist"
    if frontend_dist.exists():
        app.mount("/", StaticFiles(directory=frontend_dist, html=True), name="frontend")
    return app
