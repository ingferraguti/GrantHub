from __future__ import annotations

import csv
import hashlib
import io
import json
import sqlite3
from dataclasses import dataclass
from datetime import UTC, date, datetime
from itertools import product
from typing import Any

from granthub.adapters import (
    DatabaseNotificationAdapter,
    SimulatedProvisioningAdapter,
    SimulatedSignatureAdapter,
    SyntheticDirectoryAdapter,
)
from granthub.repository import add_request_item_role, insert, new_uuid
from granthub.security import AuthorizationService


class DomainError(Exception):
    status_code = 400
    code = "DOMAIN_ERROR"


class NotFoundError(DomainError):
    status_code = 404
    code = "NOT_FOUND"


class ForbiddenError(DomainError):
    status_code = 403
    code = "ACCESS_DENIED"


class ConflictError(DomainError):
    status_code = 409
    code = "CONFLICT"


class ValidationError(DomainError):
    status_code = 422
    code = "VALIDATION_ERROR"


def utcnow() -> str:
    return datetime.now(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def today() -> str:
    return date.today().isoformat()


def json_value(value: Any, default: Any) -> Any:
    if value is None:
        return default
    if isinstance(value, (dict, list)):
        return value
    try:
        return json.loads(value)
    except (TypeError, json.JSONDecodeError):
        return default


def row_dict(row) -> dict | None:
    return dict(row) if row else None


def functional_audit(conn, action: str, entity_type: str, entity_id: str, *, actor_id: str | None, correlation_id: str | None = None, outcome: str = "SUCCESS", reason: str | None = None, metadata: dict | None = None) -> str:
    return insert(
        conn,
        "audit_logs",
        actor_id=actor_id,
        actor_type="USER" if actor_id else "SYSTEM",
        action=action,
        entity_type=entity_type,
        entity_id=entity_id,
        correlation_id=correlation_id,
        outcome=outcome,
        reason=reason,
        audit_kind="FUNCTIONAL",
        metadata_json=metadata or {},
    )


def _require_permission(conn, user_id: str, permission: str, resource: dict | None = None) -> None:
    authz = AuthorizationService(conn)
    allowed = authz.can(user_id, permission, resource) if resource else authz.has_permission(user_id, permission)
    if not allowed:
        raise ForbiddenError("Non sei autorizzato a eseguire questa operazione.")


class CatalogService:
    def __init__(self, conn, *, grants_enabled: bool = True, conformia_enabled: bool = True) -> None:
        self.conn = conn
        self.grants_enabled = grants_enabled
        self.conformia_enabled = conformia_enabled

    def list_applications(self, user_id: str, *, include_inactive: bool = False) -> list[dict]:
        _require_permission(self.conn, user_id, "application.read")
        where = "" if include_inactive else "WHERE a.status='ACTIVE'"
        rows = self.conn.execute(
            f"""
            SELECT a.*,
              (SELECT count(*) FROM application_roles r WHERE r.application_id=a.id AND r.is_active=1) role_count,
              (SELECT count(*) FROM application_form_fields f WHERE f.application_id=a.id AND f.is_active=1 AND f.configuration_version=a.configuration_version) field_count,
              EXISTS(SELECT 1 FROM application_privacy_profiles pp WHERE pp.application_id=a.id AND pp.configuration_version=a.configuration_version) privacy_profile_complete
            FROM applications a {where} ORDER BY a.name
            """
        ).fetchall()
        return [self._application_payload(row) for row in rows]

    def get_application(self, user_id: str, application_id: str) -> dict:
        _require_permission(self.conn, user_id, "application.read")
        row = self.conn.execute("SELECT * FROM applications WHERE id=?", (application_id,)).fetchone()
        if not row:
            raise NotFoundError("Applicativo non trovato.")
        return self._application_payload(row, full=True)

    def create_application(self, user_id: str, data: dict, *, correlation_id: str | None = None) -> dict:
        _require_permission(self.conn, user_id, "application.configure")
        if self.conformia_enabled:
            self._validate_privacy_profile(data.get("privacy"))
        code = data["code"].strip().upper()
        if self.conn.execute("SELECT 1 FROM applications WHERE code=?", (code,)).fetchone():
            raise ConflictError("Esiste già un applicativo con questo codice.")
        app_id = insert(
            self.conn,
            "applications",
            code=code,
            name=data["name"].strip(),
            description=data.get("description"),
            category=data.get("category"),
            criticality_level=data.get("criticality_level", "MEDIUM"),
            status=data.get("status", "ACTIVE"),
            provisioning_mode=data.get("provisioning_mode", "MANUAL"),
            requires_data_owner_validation=int(bool(data.get("requires_data_owner_validation"))),
            requires_application_owner_validation=int(bool(data.get("requires_application_owner_validation"))),
            requires_digital_signature=int(bool(data.get("requires_digital_signature"))),
            allows_temporary_grants=int(bool(data.get("allows_temporary_grants"))),
            integration_key=data.get("integration_key"),
        )
        for order, role in enumerate(data.get("roles", [])):
            insert(
                self.conn,
                "application_roles",
                application_id=app_id,
                code=role["code"].strip().upper(),
                name=role["name"].strip(),
                description=role.get("description"),
                privilege_level=role.get("privilege_level", "LOW"),
                max_duration_days=role.get("max_duration_days"),
                display_order=order,
            )
        for order, field in enumerate(data.get("fields", [])):
            self._insert_field(app_id, 1, order, field)
        if self.conformia_enabled:
            self._insert_privacy_profile(app_id, 1, data["privacy"])
        if self.grants_enabled:
            workflow = data.get("workflow") or self._default_workflow(data)
            self._create_workflow(app_id, code, data["name"], 1, workflow)
        functional_audit(self.conn, "APPLICATION_CREATED", "Application", app_id, actor_id=user_id, correlation_id=correlation_id)
        self.conn.commit()
        return self.get_application(user_id, app_id)

    def publish_configuration(self, user_id: str, application_id: str, data: dict, *, expected_version: int, correlation_id: str | None = None) -> dict:
        _require_permission(self.conn, user_id, "application.configure")
        if self.conformia_enabled:
            self._validate_privacy_profile(data.get("privacy"))
        current = self.conn.execute("SELECT * FROM applications WHERE id=?", (application_id,)).fetchone()
        if not current:
            raise NotFoundError("Applicativo non trovato.")
        if current["configuration_version"] != expected_version:
            raise ConflictError("La configurazione è stata modificata da un altro utente.")
        version = expected_version + 1
        changed = self.conn.execute(
            """
            UPDATE applications SET name=?, description=?, category=?, criticality_level=?, status=?,
              provisioning_mode=?, requires_data_owner_validation=?, requires_application_owner_validation=?,
              requires_digital_signature=?, allows_temporary_grants=?, integration_key=?,
              configuration_version=?, updated_at=CURRENT_TIMESTAMP
            WHERE id=? AND configuration_version=?
            """,
            (
                data.get("name", current["name"]), data.get("description", current["description"]),
                data.get("category", current["category"]), data.get("criticality_level", current["criticality_level"]),
                data.get("status", current["status"]), data.get("provisioning_mode", current["provisioning_mode"]),
                int(bool(data.get("requires_data_owner_validation", current["requires_data_owner_validation"]))),
                int(bool(data.get("requires_application_owner_validation", current["requires_application_owner_validation"]))),
                int(bool(data.get("requires_digital_signature", current["requires_digital_signature"]))),
                int(bool(data.get("allows_temporary_grants", current["allows_temporary_grants"]))),
                data.get("integration_key", current["integration_key"]), version, application_id, expected_version,
            ),
        ).rowcount
        if not changed:
            raise ConflictError("Conflitto di versione.")
        for order, field in enumerate(data.get("fields", [])):
            self._insert_field(application_id, version, order, field)
        if self.conformia_enabled:
            self._insert_privacy_profile(application_id, version, data["privacy"])
        requested_roles = {role["code"].strip().upper(): role for role in data.get("roles", [])}
        if requested_roles:
            existing_roles = {row["code"]: row for row in self.conn.execute("SELECT * FROM application_roles WHERE application_id=?", (application_id,))}
            for code, role in requested_roles.items():
                if code in existing_roles:
                    self.conn.execute(
                        """UPDATE application_roles SET name=?,description=?,privilege_level=?,max_duration_days=?,
                           display_order=?,configuration_version=?,is_active=1 WHERE id=?""",
                        (role["name"], role.get("description"), role.get("privilege_level", "LOW"), role.get("max_duration_days"), list(requested_roles).index(code), version, existing_roles[code]["id"]),
                    )
                else:
                    insert(self.conn, "application_roles", application_id=application_id, code=code, name=role["name"], description=role.get("description"), privilege_level=role.get("privilege_level", "LOW"), max_duration_days=role.get("max_duration_days"), display_order=list(requested_roles).index(code), configuration_version=version)
            for code, role in existing_roles.items():
                if code not in requested_roles:
                    self.conn.execute("UPDATE application_roles SET is_active=0 WHERE id=?", (role["id"],))
        if self.grants_enabled:
            self.conn.execute("UPDATE application_workflows SET is_active=0, valid_to=? WHERE application_id=? AND is_active=1", (utcnow(), application_id))
            merged = dict(current) | data
            self._create_workflow(application_id, current["code"], data.get("name", current["name"]), version, data.get("workflow") or self._default_workflow(merged))
        functional_audit(self.conn, "APPLICATION_CONFIGURATION_PUBLISHED", "Application", application_id, actor_id=user_id, correlation_id=correlation_id, metadata={"version": version})
        self.conn.commit()
        return self.get_application(user_id, application_id)

    def _insert_field(self, application_id: str, version: int, order: int, field: dict) -> None:
        insert(
            self.conn,
            "application_form_fields",
            application_id=application_id,
            field_key=field["key"],
            label=field["label"],
            help_text=field.get("help_text"),
            field_type=field.get("type", "TEXT"),
            is_required=int(bool(field.get("required"))),
            is_read_only=int(bool(field.get("read_only"))),
            display_order=field.get("display_order", order),
            options_json=field.get("options", {}),
            validation_rules_json=field.get("validation", {}),
            visibility_rules_json=field.get("visibility", {}),
            data_source=field.get("data_source"),
            configuration_version=version,
        )

    @staticmethod
    def _validate_privacy_profile(privacy: dict | None) -> None:
        if privacy is None:
            raise ValidationError("La scheda GDPR del software Ã¨ obbligatoria.")
        if privacy.get("processes_personal_data"):
            required = {
                "data_subject_categories": "categorie di interessati",
                "personal_data_categories": "categorie di dati personali",
                "hosting_locations": "localizzazione dei dati",
                "retention_policy": "politica di conservazione",
                "security_measures": "misure di sicurezza",
                "privacy_contact": "referente privacy",
            }
            missing = [label for key, label in required.items() if not privacy.get(key)]
            if missing:
                raise ValidationError("Completa la scheda GDPR: " + ", ".join(missing) + ".")
        if privacy.get("transfers_outside_eea") and not privacy.get("transfer_countries"):
            raise ValidationError("Indica i paesi destinatari del trasferimento extra SEE.")
        if privacy.get("transfers_outside_eea") and not privacy.get("transfer_safeguards"):
            raise ValidationError("Indica le garanzie per il trasferimento extra SEE.")
        if privacy.get("supplier_role") in {"PROCESSOR", "SUB_PROCESSOR"} and not privacy.get("article_28_agreement_reference"):
            raise ValidationError("Indica il riferimento all'atto ex articolo 28 per il fornitore.")

    def _insert_privacy_profile(self, application_id: str, version: int, privacy: dict) -> None:
        insert(
            self.conn, "application_privacy_profiles", application_id=application_id, configuration_version=version,
            processes_personal_data=int(bool(privacy.get("processes_personal_data"))),
            data_subject_categories_json=privacy.get("data_subject_categories", []),
            personal_data_categories_json=privacy.get("personal_data_categories", []),
            special_category_data=int(bool(privacy.get("special_category_data"))),
            criminal_offence_data=int(bool(privacy.get("criminal_offence_data"))),
            recipient_categories_json=privacy.get("recipient_categories", []),
            hosting_locations_json=privacy.get("hosting_locations", []),
            transfers_outside_eea=int(bool(privacy.get("transfers_outside_eea"))),
            transfer_countries_json=privacy.get("transfer_countries", []), transfer_safeguards=privacy.get("transfer_safeguards"),
            retention_policy=privacy.get("retention_policy"), security_measures_json=privacy.get("security_measures", []),
            supplier_name=privacy.get("supplier_name"), supplier_role=privacy.get("supplier_role") or "NONE",
            article_28_agreement_reference=privacy.get("article_28_agreement_reference"), privacy_contact=privacy.get("privacy_contact"),
            last_assessment_at=utcnow(),
        )

    def _create_workflow(self, application_id: str, code: str, name: str, version: int, steps: list[dict]) -> str:
        template_id = insert(
            self.conn,
            "workflow_templates",
            code=f"{code}-ACCESS",
            name=f"Workflow {name}",
            description="Workflow configurato per il prototipo GrantHub",
            configuration_version=version,
            status="PUBLISHED",
            published_at=utcnow(),
        )
        for order, step in enumerate(steps, 1):
            insert(
                self.conn,
                "workflow_step_definitions",
                workflow_template_id=template_id,
                step_type=step["type"],
                step_order=step.get("order", order),
                approver_rule=step.get("approver_rule"),
                is_required=int(step.get("required", True)),
                configuration_json=step.get("configuration", {}),
            )
        insert(self.conn, "application_workflows", application_id=application_id, workflow_template_id=template_id, valid_from=utcnow())
        return template_id

    @staticmethod
    def _default_workflow(data: dict) -> list[dict]:
        steps = []
        if data.get("requires_data_owner_validation"):
            steps.append({"type": "DATA_PROCESSING_APPROVAL", "approver_rule": "PURPOSE_OR_ORG_SCOPE"})
        if data.get("requires_application_owner_validation"):
            steps.append({"type": "APPLICATION_APPROVAL", "approver_rule": "APPLICATION_SCOPE"})
        if data.get("requires_digital_signature"):
            steps.append({"type": "DIGITAL_SIGNATURE", "approver_rule": "REQUESTER"})
        steps.append({"type": "TECHNICAL_EXECUTION"})
        return steps

    def _application_payload(self, row, *, full: bool = False) -> dict:
        payload = dict(row)
        for key in ("requires_data_owner_validation", "requires_application_owner_validation", "requires_digital_signature", "allows_temporary_grants"):
            payload[key] = bool(payload.get(key))
        if not self.conformia_enabled:
            payload.pop("privacy_profile_complete", None)
        if not full:
            return payload
        app_id = row["id"]
        version = row["configuration_version"]
        if self.grants_enabled:
            payload["roles"] = [dict(r) for r in self.conn.execute("SELECT * FROM application_roles WHERE application_id=? AND is_active=1 ORDER BY display_order,name", (app_id,))]
            payload["fields"] = [self._field_payload(r) for r in self.conn.execute("SELECT * FROM application_form_fields WHERE application_id=? AND configuration_version=? AND is_active=1 ORDER BY display_order", (app_id, version))]
        if self.conformia_enabled:
            privacy = self.conn.execute(
                "SELECT * FROM application_privacy_profiles WHERE application_id=? AND configuration_version=?",
                (app_id, version),
            ).fetchone()
            payload["privacy"] = self._privacy_payload(privacy) if privacy else None
        if self.grants_enabled:
            workflow = self.conn.execute(
                """SELECT wt.* FROM workflow_templates wt JOIN application_workflows aw ON aw.workflow_template_id=wt.id
                   WHERE aw.application_id=? AND aw.is_active=1 ORDER BY wt.configuration_version DESC LIMIT 1""", (app_id,)
            ).fetchone()
            payload["workflow"] = None
            if workflow:
                wf = dict(workflow)
                wf["steps"] = [self._workflow_step_payload(s) for s in self.conn.execute("SELECT * FROM workflow_step_definitions WHERE workflow_template_id=? ORDER BY step_order", (workflow["id"],))]
                payload["workflow"] = wf
        return payload

    @staticmethod
    def _field_payload(row) -> dict:
        result = dict(row)
        result["required"] = bool(result.pop("is_required"))
        result["read_only"] = bool(result.pop("is_read_only"))
        result["key"] = result.pop("field_key")
        result["type"] = result.pop("field_type")
        result["options"] = json_value(result.pop("options_json"), {})
        result["validation"] = json_value(result.pop("validation_rules_json"), {})
        result["visibility"] = json_value(result.pop("visibility_rules_json"), {})
        return result

    @staticmethod
    def _workflow_step_payload(row) -> dict:
        result = dict(row)
        result["required"] = bool(result.pop("is_required"))
        result["configuration"] = json_value(result.pop("configuration_json"), {})
        return result

    @staticmethod
    def _privacy_payload(row) -> dict:
        result = dict(row)
        for key in ("processes_personal_data", "special_category_data", "criminal_offence_data", "transfers_outside_eea"):
            result[key] = bool(result[key])
        for source, target in (
            ("data_subject_categories_json", "data_subject_categories"),
            ("personal_data_categories_json", "personal_data_categories"),
            ("recipient_categories_json", "recipient_categories"),
            ("hosting_locations_json", "hosting_locations"),
            ("transfer_countries_json", "transfer_countries"),
            ("security_measures_json", "security_measures"),
        ):
            result[target] = json_value(result.pop(source), [])
        return result


class AccessProfileCatalogService:
    """GrantHub-owned bundles of application roles, independent from GDPR."""

    def __init__(self, conn) -> None:
        self.conn = conn

    def list_groups(self, user_id: str, *, include_inactive: bool = False) -> list[dict]:
        _require_permission(self.conn, user_id, "access-profile.read")
        where = "" if include_inactive else "WHERE g.status='ACTIVE'"
        rows = self.conn.execute(
            f"""SELECT g.*,COALESCE(u.display_name,u.username) owner_name,
                       (SELECT count(*) FROM application_group_members m WHERE m.application_group_id=g.id) application_count,
                       (SELECT count(*) FROM access_profiles p WHERE p.application_group_id=g.id AND p.status='ACTIVE') profile_count
                FROM application_groups g LEFT JOIN users u ON u.id=g.owner_user_id
                {where} ORDER BY g.name"""
        ).fetchall()
        return [dict(row) for row in rows]

    def get_group(self, user_id: str, group_id: str) -> dict:
        _require_permission(self.conn, user_id, "access-profile.read")
        group = self.conn.execute("SELECT * FROM application_groups WHERE id=?", (group_id,)).fetchone()
        if not group:
            raise NotFoundError("Gruppo applicativo non trovato.")
        payload = dict(group)
        payload["applications"] = [dict(row) for row in self.conn.execute(
            """SELECT a.id,a.code,a.name,a.description,a.provisioning_mode,m.display_order
               FROM application_group_members m JOIN applications a ON a.id=m.application_id
               WHERE m.application_group_id=? ORDER BY m.display_order,a.name""", (group_id,)
        )]
        payload["profiles"] = [self._profile_payload(row) for row in self.conn.execute(
            "SELECT * FROM access_profiles WHERE application_group_id=? AND status='ACTIVE' ORDER BY name", (group_id,)
        )]
        return payload

    def get_profile(self, user_id: str, profile_id: str) -> dict:
        _require_permission(self.conn, user_id, "access-profile.read")
        row = self.conn.execute(
            """SELECT p.*,g.code group_code,g.name group_name,g.status group_status
               FROM access_profiles p JOIN application_groups g ON g.id=p.application_group_id WHERE p.id=?""",
            (profile_id,),
        ).fetchone()
        if not row:
            raise NotFoundError("Profilo abilitativo non trovato.")
        return self._profile_payload(row)

    def create_group(self, user_id: str, data: dict, *, correlation_id: str | None = None) -> dict:
        _require_permission(self.conn, user_id, "access-profile.configure")
        code = data["code"].strip().upper()
        if self.conn.execute("SELECT 1 FROM application_groups WHERE code=?", (code,)).fetchone():
            raise ConflictError("Esiste già un gruppo applicativo con questo codice.")
        application_ids = list(dict.fromkeys(data.get("application_ids") or []))
        if not application_ids:
            raise ValidationError("Il gruppo deve comprendere almeno un applicativo.")
        marks = ",".join("?" for _ in application_ids)
        existing = {row["id"] for row in self.conn.execute(
            f"SELECT id FROM applications WHERE status='ACTIVE' AND id IN ({marks})", application_ids
        )}
        if existing != set(application_ids):
            raise ValidationError("Uno o più applicativi del gruppo non sono disponibili.")
        profiles = data.get("profiles") or []
        if not profiles:
            raise ValidationError("Definisci almeno un profilo abilitativo.")
        owner_id = data.get("owner_user_id")
        if owner_id and not self.conn.execute("SELECT 1 FROM users WHERE id=? AND account_status='ACTIVE'", (owner_id,)).fetchone():
            raise ValidationError("Il responsabile del gruppo non è valido.")
        group_id = insert(
            self.conn, "application_groups", code=code, name=data["name"].strip(),
            description=data.get("description"), owner_user_id=owner_id, status=data.get("status", "ACTIVE"),
        )
        for order, application_id in enumerate(application_ids):
            insert(self.conn, "application_group_members", application_group_id=group_id, application_id=application_id, display_order=order)
        seen_codes = set()
        for profile in profiles:
            profile_code = profile["code"].strip().upper()
            if profile_code in seen_codes:
                raise ValidationError("I codici dei profili abilitativi devono essere univoci nel gruppo.")
            seen_codes.add(profile_code)
            profile_id = insert(
                self.conn, "access_profiles", application_group_id=group_id, code=profile_code,
                name=profile["name"].strip(), description=profile.get("description"),
            )
            mappings = profile.get("application_roles") or []
            mapped_apps = {mapping["application_id"] for mapping in mappings if mapping.get("application_role_ids")}
            if mapped_apps != set(application_ids):
                raise ValidationError(f"Il profilo {profile['name']} deve indicare almeno un ruolo per ogni applicativo.")
            for mapping in mappings:
                application_id = mapping["application_id"]
                for role_id in dict.fromkeys(mapping.get("application_role_ids") or []):
                    if not self.conn.execute(
                        "SELECT 1 FROM application_roles WHERE id=? AND application_id=? AND is_active=1", (role_id, application_id)
                    ).fetchone():
                        raise ValidationError("Il profilo contiene un ruolo applicativo non valido.")
                    insert(
                        self.conn, "access_profile_application_roles", access_profile_id=profile_id,
                        application_id=application_id, application_role_id=role_id,
                    )
        functional_audit(self.conn, "APPLICATION_GROUP_CREATED", "ApplicationGroup", group_id, actor_id=user_id, correlation_id=correlation_id)
        self.conn.commit()
        return self.get_group(user_id, group_id)

    def _profile_payload(self, row) -> dict:
        payload = dict(row)
        payload["application_roles"] = [dict(item) for item in self.conn.execute(
            """SELECT m.application_id,a.code application_code,a.name application_name,
                      ar.id application_role_id,ar.code application_role_code,ar.name application_role_name
               FROM access_profile_application_roles m JOIN applications a ON a.id=m.application_id
               JOIN application_roles ar ON ar.id=m.application_role_id
               WHERE m.access_profile_id=? ORDER BY a.name,ar.name""", (row["id"],)
        )]
        return payload


class DataProcessingCatalogService:
    """Catalog of optional operational processing bundles.

    The objects governed here are authorization bundles. They are deliberately
    not represented as a complete GDPR Article 30 record of processing.
    """

    def __init__(self, conn, *, grants_enabled: bool = True) -> None:
        self.conn = conn
        self.grants_enabled = grants_enabled

    def list(self, user_id: str, *, include_inactive: bool = False) -> list[dict]:
        _require_permission(self.conn, user_id, "data-processing.read")
        where = "" if include_inactive else "WHERE dp.status='ACTIVE'"
        rows = self.conn.execute(
            f"""SELECT dp.*,COALESCE(u.display_name,u.username) operational_owner_name,
                       (SELECT count(DISTINCT application_id) FROM (
                          SELECT dpa.application_id FROM data_processing_applications dpa WHERE dpa.data_processing_id=dp.id
                          UNION
                          SELECT gm.application_id FROM data_processing_access_profiles dpp
                          JOIN access_profiles xp ON xp.id=dpp.access_profile_id
                          JOIN application_group_members gm ON gm.application_group_id=xp.application_group_id
                          WHERE dpp.data_processing_id=dp.id
                       )) application_count,
                       (SELECT count(*) FROM data_processing_roles dpr WHERE dpr.data_processing_id=dp.id AND dpr.is_active=1) role_count,
                       (SELECT count(*) FROM data_processing_access_profiles dpp WHERE dpp.data_processing_id=dp.id) profile_count,
                       (SELECT pr.id FROM processing_register_records pr WHERE pr.data_processing_id=dp.id) register_id,
                       (SELECT pr.status FROM processing_register_records pr WHERE pr.data_processing_id=dp.id) register_status,
                       (SELECT pr.record_number FROM processing_register_records pr WHERE pr.data_processing_id=dp.id) register_number
                FROM data_processings dp JOIN users u ON u.id=dp.operational_owner_user_id
                {where} ORDER BY dp.name"""
        ).fetchall()
        return [dict(row) for row in rows]

    def get(self, user_id: str, processing_id: str) -> dict:
        _require_permission(self.conn, user_id, "data-processing.read")
        row = self.conn.execute(
            """SELECT dp.*,COALESCE(u.display_name,u.username) operational_owner_name
               FROM data_processings dp JOIN users u ON u.id=dp.operational_owner_user_id WHERE dp.id=?""",
            (processing_id,),
        ).fetchone()
        if not row:
            raise NotFoundError("Trattamento dati non trovato.")
        payload = dict(row)
        payload["delegates"] = [dict(r) for r in self.conn.execute(
            """SELECT u.id user_id,COALESCE(u.display_name,u.username) display_name,d.delegation_note,d.valid_from,d.valid_to
               FROM data_processing_delegates d JOIN users u ON u.id=d.user_id
               WHERE d.data_processing_id=? AND d.status='ACTIVE' ORDER BY display_name""", (processing_id,)
        )]
        payload["applications"] = [dict(r) for r in self.conn.execute(
            """SELECT a.id,a.code,a.name,a.description,a.provisioning_mode,dpa.display_order
               FROM data_processing_applications dpa JOIN applications a ON a.id=dpa.application_id
               WHERE dpa.data_processing_id=? ORDER BY dpa.display_order,a.name""", (processing_id,)
        )]
        roles = []
        for role in self.conn.execute(
            "SELECT * FROM data_processing_roles WHERE data_processing_id=? AND is_active=1 ORDER BY name", (processing_id,)
        ):
            item = dict(role)
            item["application_roles"] = [dict(r) for r in self.conn.execute(
                """SELECT m.application_id,a.code application_code,a.name application_name,
                          ar.id application_role_id,ar.code application_role_code,ar.name application_role_name
                   FROM data_processing_role_application_roles m
                   JOIN applications a ON a.id=m.application_id
                   JOIN application_roles ar ON ar.id=m.application_role_id
                   WHERE m.data_processing_role_id=? ORDER BY a.name,ar.name""", (role["id"],)
            )]
            roles.append(item)
        payload["roles"] = roles
        linked_profiles = self.conn.execute(
            """SELECT p.*,g.code group_code,g.name group_name,dpp.display_order
               FROM data_processing_access_profiles dpp JOIN access_profiles p ON p.id=dpp.access_profile_id
               JOIN application_groups g ON g.id=p.application_group_id
               WHERE dpp.data_processing_id=? AND p.status='ACTIVE' ORDER BY dpp.display_order,p.name""", (processing_id,)
        ).fetchall()
        payload["access_profiles"] = [AccessProfileCatalogService(self.conn)._profile_payload(profile) for profile in linked_profiles]
        if linked_profiles:
            payload["applications"] = [dict(row) for row in self.conn.execute(
                """SELECT DISTINCT a.id,a.code,a.name,a.description,a.provisioning_mode,gm.display_order
                   FROM data_processing_access_profiles dpp JOIN access_profiles p ON p.id=dpp.access_profile_id
                   JOIN application_group_members gm ON gm.application_group_id=p.application_group_id
                   JOIN applications a ON a.id=gm.application_id
                   WHERE dpp.data_processing_id=? ORDER BY gm.display_order,a.name""", (processing_id,)
            )]
        record = self.conn.execute("SELECT id,record_number,status,version,last_updated_at,next_review_at FROM processing_register_records WHERE data_processing_id=?", (processing_id,)).fetchone()
        payload["register"] = dict(record) if record else None
        return payload

    def create(self, user_id: str, data: dict, *, correlation_id: str | None = None) -> dict:
        _require_permission(self.conn, user_id, "data-processing.configure")
        code = data["code"].strip().upper()
        if self.conn.execute("SELECT 1 FROM data_processings WHERE code=?", (code,)).fetchone():
            raise ConflictError("Esiste giÃ  un trattamento dati con questo codice.")
        description = data.get("description", "").strip()
        if not description:
            raise ValidationError("La descrizione del trattamento Ã¨ obbligatoria.")
        owner = self.conn.execute("SELECT id FROM users WHERE id=? AND account_status='ACTIVE'", (data["operational_owner_user_id"],)).fetchone()
        if not owner:
            raise ValidationError("Il responsabile operativo non Ã¨ valido.")
        application_ids = list(dict.fromkeys(data.get("application_ids") or []))
        access_profile_ids = list(dict.fromkeys(data.get("access_profile_ids") or []))
        if self.grants_enabled and not access_profile_ids and not application_ids:
            raise ValidationError("Collega almeno un profilo abilitativo al trattamento.")
        existing_profiles = set()
        if access_profile_ids:
            marks = ",".join("?" for _ in access_profile_ids)
            existing_profiles = {row["id"] for row in self.conn.execute(
                f"""SELECT p.id FROM access_profiles p JOIN application_groups g ON g.id=p.application_group_id
                    WHERE p.status='ACTIVE' AND g.status='ACTIVE' AND p.id IN ({marks})""", access_profile_ids
            )}
            if existing_profiles != set(access_profile_ids):
                raise ValidationError("Uno o più profili abilitativi non sono disponibili.")
        existing_apps = {r["id"] for r in self.conn.execute(
            f"SELECT id FROM applications WHERE status='ACTIVE' AND id IN ({','.join('?' for _ in application_ids)})", application_ids
        )}
        if existing_apps != set(application_ids):
            raise ValidationError("Uno o piÃ¹ applicativi non sono disponibili.")
        roles = data.get("roles") or []
        if self.grants_enabled and not access_profile_ids and not roles:
            raise ValidationError("Definisci almeno un ruolo nel trattamento.")
        processing_id = insert(
            self.conn, "data_processings", code=code, name=data["name"].strip(), description=description,
            operational_owner_user_id=owner["id"], status=data.get("status", "ACTIVE"),
        )
        for order, application_id in enumerate(application_ids):
            insert(self.conn, "data_processing_applications", data_processing_id=processing_id, application_id=application_id, display_order=order)
        for delegate_id in dict.fromkeys(data.get("delegate_user_ids") or []):
            if not self.conn.execute("SELECT 1 FROM users WHERE id=? AND account_status='ACTIVE'", (delegate_id,)).fetchone():
                raise ValidationError("Uno o piÃ¹ delegati non sono validi.")
            if delegate_id != owner["id"]:
                insert(self.conn, "data_processing_delegates", data_processing_id=processing_id, user_id=delegate_id, delegation_note="Delega autorizzativa interna")
        for order, profile_id in enumerate(access_profile_ids):
            insert(self.conn, "data_processing_access_profiles", data_processing_id=processing_id, access_profile_id=profile_id, display_order=order)
        seen_codes = set()
        for role_data in roles if self.grants_enabled and not access_profile_ids else []:
            role_code = role_data["code"].strip().upper()
            if role_code in seen_codes:
                raise ValidationError("I codici dei ruoli di trattamento devono essere univoci.")
            seen_codes.add(role_code)
            processing_role_id = insert(
                self.conn, "data_processing_roles", data_processing_id=processing_id, code=role_code,
                name=role_data["name"].strip(), description=role_data.get("description"),
            )
            mappings = role_data.get("application_roles") or []
            mapped_apps = {mapping["application_id"] for mapping in mappings if mapping.get("application_role_ids")}
            if mapped_apps != set(application_ids):
                raise ValidationError(f"Il ruolo {role_data['name']} deve mappare almeno un ruolo per ogni applicativo.")
            for mapping in mappings:
                application_id = mapping["application_id"]
                if application_id not in existing_apps:
                    raise ValidationError("La mappatura contiene un applicativo esterno al trattamento.")
                for application_role_id in dict.fromkeys(mapping.get("application_role_ids") or []):
                    valid = self.conn.execute(
                        "SELECT 1 FROM application_roles WHERE id=? AND application_id=? AND is_active=1",
                        (application_role_id, application_id),
                    ).fetchone()
                    if not valid:
                        raise ValidationError("La mappatura contiene un ruolo applicativo non valido.")
                    insert(
                        self.conn, "data_processing_role_application_roles", data_processing_role_id=processing_role_id,
                        application_id=application_id, application_role_id=application_role_id,
                    )
        ProcessingRegisterService(self.conn).create_for_processing(
            user_id, processing_id, data.get("register_record") or data.get("register"), correlation_id=correlation_id, commit=False
        )
        functional_audit(self.conn, "DATA_PROCESSING_CREATED", "DataProcessing", processing_id, actor_id=user_id, correlation_id=correlation_id)
        self.conn.commit()
        return self.get(user_id, processing_id)


class ProcessingRegisterService:
    JSON_FIELDS = {
        "joint_controllers": "joint_controllers_json",
        "purposes": "purposes_json",
        "legal_bases": "legal_bases_json",
        "data_subject_categories": "data_subject_categories_json",
        "personal_data_categories": "personal_data_categories_json",
        "special_category_conditions": "special_category_conditions_json",
        "recipient_categories": "recipient_categories_json",
        "third_country_transfers": "third_country_transfers_json",
        "security_measures": "security_measures_json",
        "processing_categories": "processing_categories_json",
    }

    def __init__(self, conn) -> None:
        self.conn = conn

    def _can_read(self, user_id: str, processing_id: str) -> bool:
        authz = AuthorizationService(self.conn)
        if not authz.has_permission(user_id, "processing-register.read"):
            return False
        if authz.has_permission(user_id, "processing-register.export"):
            return True
        return bool(self.conn.execute(
            "SELECT 1 FROM data_processings WHERE id=? AND operational_owner_user_id=?", (processing_id, user_id)
        ).fetchone() or self.conn.execute(
            "SELECT 1 FROM data_processing_delegates WHERE data_processing_id=? AND user_id=? AND status='ACTIVE'",
            (processing_id, user_id),
        ).fetchone())

    def _can_configure(self, user_id: str, processing_id: str) -> bool:
        authz = AuthorizationService(self.conn)
        if not authz.has_permission(user_id, "processing-register.configure"):
            return False
        if authz.has_permission(user_id, "data-processing.configure"):
            return True
        return self._can_read(user_id, processing_id)

    @staticmethod
    def _validate(data: dict | None) -> None:
        if not data:
            raise ValidationError("La voce del Registro dei trattamenti Ã¨ obbligatoria.")
        required_lists = {
            "purposes": "finalitÃ ", "legal_bases": "basi giuridiche",
            "data_subject_categories": "categorie di interessati",
            "personal_data_categories": "categorie di dati personali",
            "security_measures": "misure di sicurezza",
        }
        missing = [label for key, label in required_lists.items() if not data.get(key)]
        required_text = {"controller_name": "titolare", "controller_contact": "contatto del titolare", "erasure_time_limits": "termini di cancellazione"}
        missing.extend(label for key, label in required_text.items() if not str(data.get(key) or "").strip())
        if missing:
            raise ValidationError("Completa il Registro: " + ", ".join(missing) + ".")
        if data.get("dpia_status") == "COMPLETED" and not data.get("dpia_reference"):
            raise ValidationError("Indica il riferimento alla DPIA completata.")
        if data.get("dpia_required") and data.get("dpia_status") == "NOT_REQUIRED":
            raise ValidationError("Lo stato DPIA non Ã¨ coerente con l'obbligatorietÃ  indicata.")

    def create_for_processing(self, user_id: str, processing_id: str, data: dict | None, *, correlation_id: str | None = None, commit: bool = True) -> dict:
        if not self._can_configure(user_id, processing_id):
            raise ForbiddenError("Non sei autorizzato a configurare il Registro dei trattamenti.")
        self._validate(data)
        if self.conn.execute("SELECT 1 FROM processing_register_records WHERE data_processing_id=?", (processing_id,)).fetchone():
            raise ConflictError("Esiste giÃ  una voce di registro per il trattamento.")
        count = self.conn.execute("SELECT count(*) FROM processing_register_records").fetchone()[0] + 1
        record_id = insert(
            self.conn, "processing_register_records", data_processing_id=processing_id,
            record_number=f"ROPA-{datetime.now(UTC).year}-{count:04d}",
            **self._columns(data),
            published_at=utcnow() if data.get("status") == "PUBLISHED" else None,
        )
        record = self.conn.execute("SELECT * FROM processing_register_records WHERE id=?", (record_id,)).fetchone()
        self._snapshot(record, user_id, "Prima istituzione della scheda")
        functional_audit(self.conn, "PROCESSING_REGISTER_CREATED", "ProcessingRegisterRecord", record_id, actor_id=user_id, correlation_id=correlation_id)
        if commit:
            self.conn.commit()
        return self._payload(record)

    def list(self, user_id: str, *, status: str | None = None, query: str = "") -> list[dict]:
        _require_permission(self.conn, user_id, "processing-register.read")
        conditions, values = ["1=1"], []
        if status:
            conditions.append("pr.status=?"); values.append(status)
        if query:
            conditions.append("(pr.record_number LIKE ? OR dp.code LIKE ? OR dp.name LIKE ?)")
            term = f"%{query}%"; values.extend([term, term, term])
        rows = self.conn.execute(
            f"""SELECT pr.*,dp.code processing_code,dp.name processing_name,dp.description,
                       COALESCE(u.display_name,u.username) operational_owner_name,
                       (SELECT count(DISTINCT application_id) FROM (
                          SELECT dpa.application_id FROM data_processing_applications dpa WHERE dpa.data_processing_id=dp.id
                          UNION
                          SELECT gm.application_id FROM data_processing_access_profiles dpp
                          JOIN access_profiles xp ON xp.id=dpp.access_profile_id
                          JOIN application_group_members gm ON gm.application_group_id=xp.application_group_id
                          WHERE dpp.data_processing_id=dp.id
                       )) application_count
                FROM processing_register_records pr JOIN data_processings dp ON dp.id=pr.data_processing_id
                JOIN users u ON u.id=dp.operational_owner_user_id
                WHERE {' AND '.join(conditions)} ORDER BY pr.record_number""", values
        ).fetchall()
        return [self._payload(row, summary=True) for row in rows if self._can_read(user_id, row["data_processing_id"])]

    def get(self, user_id: str, record_id: str) -> dict:
        row = self.conn.execute(
            """SELECT pr.*,dp.code processing_code,dp.name processing_name,dp.description,
                      COALESCE(u.display_name,u.username) operational_owner_name
               FROM processing_register_records pr JOIN data_processings dp ON dp.id=pr.data_processing_id
               JOIN users u ON u.id=dp.operational_owner_user_id WHERE pr.id=?""", (record_id,)
        ).fetchone()
        if not row:
            raise NotFoundError("Voce del Registro non trovata.")
        if not self._can_read(user_id, row["data_processing_id"]):
            raise ForbiddenError("La voce del Registro non Ã¨ visibile.")
        payload = self._payload(row)
        applications = []
        for application in self.conn.execute(
            """SELECT DISTINCT a.id,a.code,a.name,a.description,a.criticality_level,a.provisioning_mode,a.configuration_version
               FROM applications a WHERE a.id IN (
                 SELECT dpa.application_id FROM data_processing_applications dpa WHERE dpa.data_processing_id=?
                 UNION
                 SELECT gm.application_id FROM data_processing_access_profiles dpp
                 JOIN access_profiles p ON p.id=dpp.access_profile_id
                 JOIN application_group_members gm ON gm.application_group_id=p.application_group_id
                 WHERE dpp.data_processing_id=?
               ) ORDER BY a.name""", (row["data_processing_id"], row["data_processing_id"])
        ):
            item = dict(application)
            privacy = self.conn.execute(
                "SELECT * FROM application_privacy_profiles WHERE application_id=? AND configuration_version=?",
                (application["id"], application["configuration_version"]),
            ).fetchone()
            item["privacy"] = CatalogService._privacy_payload(privacy) if privacy else None
            applications.append(item)
        payload["applications"] = applications
        payload["versions"] = [dict(r) for r in self.conn.execute(
            "SELECT version,change_reason,changed_by_user_id,created_at FROM processing_register_versions WHERE processing_register_record_id=? ORDER BY version DESC",
            (record_id,),
        )]
        return payload

    def update(self, user_id: str, record_id: str, data: dict, *, correlation_id: str | None = None) -> dict:
        current = self.conn.execute("SELECT * FROM processing_register_records WHERE id=?", (record_id,)).fetchone()
        if not current:
            raise NotFoundError("Voce del Registro non trovata.")
        if not self._can_configure(user_id, current["data_processing_id"]):
            raise ForbiddenError("Non sei autorizzato ad aggiornare la voce del Registro.")
        self._validate(data)
        expected = data["expected_version"]
        if current["version"] != expected:
            raise ConflictError("La voce del Registro Ã¨ stata aggiornata da un altro utente.")
        columns = self._columns(data)
        assignments = ",".join(f"{key}=?" for key in columns)
        changed = self.conn.execute(
            f"""UPDATE processing_register_records SET {assignments},version=version+1,last_updated_at=?,last_reviewed_at=?,
                    published_at=CASE WHEN ?='PUBLISHED' THEN COALESCE(published_at,?) ELSE published_at END
                WHERE id=? AND version=?""",
            (*(json.dumps(value, sort_keys=True) if isinstance(value, (list, dict)) else value for value in columns.values()), utcnow(), utcnow(), data.get("status"), utcnow(), record_id, expected),
        ).rowcount
        if not changed:
            raise ConflictError("Conflitto di versione nel Registro.")
        updated = self.conn.execute("SELECT * FROM processing_register_records WHERE id=?", (record_id,)).fetchone()
        self._snapshot(updated, user_id, data["change_reason"])
        functional_audit(self.conn, "PROCESSING_REGISTER_UPDATED", "ProcessingRegisterRecord", record_id, actor_id=user_id, correlation_id=correlation_id, reason=data["change_reason"], metadata={"version": updated["version"]})
        self.conn.commit()
        return self.get(user_id, record_id)

    def csv_export(self, user_id: str) -> str:
        _require_permission(self.conn, user_id, "processing-register.export")
        output = io.StringIO()
        fields = ["record_number","processing_code","processing_name","status","record_role","controller_name","purposes","legal_bases","data_subject_categories","personal_data_categories","recipient_categories","third_country_transfers","erasure_time_limits","security_measures","risk_level","dpia_status","first_created_at","last_updated_at","next_review_at"]
        writer = csv.DictWriter(output, fieldnames=fields); writer.writeheader()
        for row in self.list(user_id):
            writer.writerow({key: " | ".join(row.get(key, [])) if isinstance(row.get(key), list) else row.get(key) for key in fields})
        functional_audit(self.conn, "PROCESSING_REGISTER_EXPORTED", "ProcessingRegister", "all", actor_id=user_id)
        self.conn.commit()
        return output.getvalue()

    def _columns(self, data: dict) -> dict:
        result = {
            "record_role": data.get("record_role", "CONTROLLER"), "status": data.get("status", "DRAFT"),
            "controller_name": data["controller_name"].strip(), "controller_contact": data["controller_contact"].strip(),
            "representative_contact": data.get("representative_contact"), "dpo_contact": data.get("dpo_contact"),
            "erasure_time_limits": data["erasure_time_limits"].strip(), "dpia_required": int(bool(data.get("dpia_required"))),
            "dpia_status": data.get("dpia_status", "NOT_REQUIRED"), "dpia_reference": data.get("dpia_reference"),
            "risk_level": data.get("risk_level", "MEDIUM"), "notes": data.get("notes"), "next_review_at": data.get("next_review_at"),
        }
        for source, target in self.JSON_FIELDS.items():
            result[target] = data.get(source, [])
        return result

    def _snapshot(self, record, user_id: str, reason: str) -> None:
        payload = self._payload(record)
        insert(self.conn, "processing_register_versions", processing_register_record_id=record["id"], version=record["version"], snapshot_json=payload, changed_by_user_id=user_id, change_reason=reason)

    def _payload(self, row, *, summary: bool = False) -> dict:
        result = dict(row)
        result["dpia_required"] = bool(result["dpia_required"])
        for target in self.JSON_FIELDS:
            source = self.JSON_FIELDS[target]
            result[target] = json_value(result.pop(source), [])
        if summary:
            result["completeness"] = self._completeness(result)
        return result

    @staticmethod
    def _completeness(record: dict) -> int:
        fields = ["controller_name","controller_contact","purposes","legal_bases","data_subject_categories","personal_data_categories","erasure_time_limits","security_measures"]
        return round(sum(bool(record.get(field)) for field in fields) / len(fields) * 100)


@dataclass
class LifecycleAdapters:
    directory: Any = None
    provisioning: Any = None
    signature: Any = None
    notifications: Any = None

    def __post_init__(self) -> None:
        self.directory = self.directory or SyntheticDirectoryAdapter()
        self.provisioning = self.provisioning or SimulatedProvisioningAdapter()
        self.signature = self.signature or SimulatedSignatureAdapter()
        self.notifications = self.notifications or DatabaseNotificationAdapter()


class LifecycleService:
    def __init__(self, conn, adapters: LifecycleAdapters | None = None, *, conformia_enabled: bool = True) -> None:
        self.conn = conn
        self.adapters = adapters or LifecycleAdapters()
        self.conformia_enabled = conformia_enabled

    def employees(self, user_id: str, query: str = "") -> list[dict]:
        authz = AuthorizationService(self.conn)
        if not (authz.has_permission(user_id, "employee.search") or authz.has_permission(user_id, "access-request.create.self")):
            raise ForbiddenError("Non sei autorizzato a consultare l'anagrafica.")
        employees = self.adapters.directory.search(self.conn, query)
        user = self._user(user_id)
        if authz.has_permission(user_id, "employee.search"):
            visible = []
            for employee in employees:
                resource = {
                    "type": "EmployeeProfile", "id": employee["id"], "employee_profile_id": employee["id"],
                    "manager_employee_id": employee["manager_employee_id"], "organization_unit_id": employee["primary_organization_unit_id"],
                    "company": employee["company"],
                }
                if authz.can(user_id, "employee.search", resource):
                    visible.append(employee)
            return visible
        return [e for e in employees if e["id"] == user["employee_profile_id"]]

    def create_data_processing_request(self, user_id: str, data: dict, *, correlation_id: str | None = None) -> dict:
        if data.get("access_profile_id"):
            return self._create_profile_request(
                user_id, data, data_processing_id=data["data_processing_id"], correlation_id=correlation_id
            )
        user = self._user(user_id)
        target_id = data.get("target_employee_id") or user["employee_profile_id"]
        if not target_id:
            raise ValidationError("Il profilo del destinatario non Ã¨ disponibile.")
        if target_id == user["employee_profile_id"]:
            _require_permission(self.conn, user_id, "access-request.create.self")
        else:
            _require_permission(self.conn, user_id, "access-request.create.others")
            target = self.conn.execute("SELECT * FROM employee_profiles WHERE id=?", (target_id,)).fetchone()
            if not target:
                raise NotFoundError("Destinatario non trovato.")
            resource = {
                "id": target_id, "employee_profile_id": target_id, "manager_employee_id": target["manager_employee_id"],
                "organization_unit_id": target["primary_organization_unit_id"], "company": target["company"],
            }
            authz = AuthorizationService(self.conn)
            if not (authz.can(user_id, "access-request.create.others", resource | {"type": "EmployeeProfile"}) or
                    authz.can(user_id, "access-request.create.others", resource | {"type": "OrganizationUnit"})):
                raise ForbiddenError("Il destinatario non rientra nel tuo ambito di competenza.")
        processing = self.conn.execute(
            "SELECT * FROM data_processings WHERE id=? AND status='ACTIVE'", (data["data_processing_id"],)
        ).fetchone()
        role = self.conn.execute(
            "SELECT * FROM data_processing_roles WHERE id=? AND data_processing_id=? AND is_active=1",
            (data["data_processing_role_id"], data["data_processing_id"]),
        ).fetchone()
        if not processing or not role:
            raise ValidationError("Il trattamento o il ruolo selezionato non Ã¨ disponibile.")
        mappings = self.conn.execute(
            """SELECT dpa.application_id,dpa.display_order,m.application_role_id,a.code application_code,a.name application_name,
                      a.configuration_version,ar.code role_code,ar.name role_name
               FROM data_processing_applications dpa JOIN applications a ON a.id=dpa.application_id
               JOIN data_processing_role_application_roles m ON m.application_id=dpa.application_id
               JOIN application_roles ar ON ar.id=m.application_role_id
               WHERE dpa.data_processing_id=? AND m.data_processing_role_id=? AND a.status='ACTIVE' AND ar.is_active=1
               ORDER BY dpa.display_order,ar.display_order,ar.name""",
            (processing["id"], role["id"]),
        ).fetchall()
        application_ids = [r["application_id"] for r in self.conn.execute(
            "SELECT application_id FROM data_processing_applications WHERE data_processing_id=? ORDER BY display_order", (processing["id"],)
        )]
        mapped_ids = {row["application_id"] for row in mappings}
        if not application_ids or mapped_ids != set(application_ids):
            raise ValidationError("Il ruolo di trattamento non dispone di una mappatura completa.")
        mapping_snapshot = []
        for application_id in application_ids:
            app_rows = [dict(row) for row in mappings if row["application_id"] == application_id]
            mapping_snapshot.append({
                "application_id": application_id,
                "application_code": app_rows[0]["application_code"],
                "application_name": app_rows[0]["application_name"],
                "application_configuration_version": app_rows[0]["configuration_version"],
                "roles": [{"id": row["application_role_id"], "code": row["role_code"], "name": row["role_name"]} for row in app_rows],
            })
        request_id = new_uuid()
        snapshot = {
            "id": processing["id"], "code": processing["code"], "name": processing["name"],
            "description": processing["description"], "configuration_version": processing["configuration_version"],
            "operational_owner_user_id": processing["operational_owner_user_id"],
            "role": {"id": role["id"], "code": role["code"], "name": role["name"], "description": role["description"]},
            "application_mappings": mapping_snapshot,
        }
        insert(
            self.conn, "access_requests", id=request_id, request_number=self._next_request_number(), request_type="GRANT",
            requester_user_id=user_id, target_employee_id=target_id, status="DRAFT", general_reason=data.get("general_reason"),
            origin_channel="MANUAL", drafted_at=utcnow(), correlation_id=correlation_id,
            data_processing_id=processing["id"], data_processing_role_id=role["id"], data_processing_snapshot_json=snapshot,
        )
        answers_by_application = data.get("answers_by_application") or {}
        common = {
            "organization_unit_ids": data.get("organization_unit_ids") or [],
            "purpose_ids": data.get("purpose_ids") or [],
            "specific_reason": data.get("general_reason"), "valid_from": data.get("valid_from"), "expires_at": data.get("expires_at"),
        }
        for application in mapping_snapshot:
            self._create_request_item(request_id, common | {
                "application_id": application["application_id"],
                "role_ids": [item["id"] for item in application["roles"]],
                "answers": answers_by_application.get(application["application_id"], {}),
            })
        functional_audit(self.conn, "DATA_PROCESSING_ACCESS_DRAFTED", "AccessRequest", request_id, actor_id=user_id, correlation_id=correlation_id)
        self.conn.commit()
        if data.get("submit", False):
            return self._submit_data_processing_request(user_id, request_id, expected_version=1, correlation_id=correlation_id)
        return self.request_detail(user_id, request_id, audit_read=False)

    def create_access_profile_request(self, user_id: str, data: dict, *, correlation_id: str | None = None) -> dict:
        return self._create_profile_request(user_id, data, correlation_id=correlation_id)

    def _create_profile_request(self, user_id: str, data: dict, *, data_processing_id: str | None = None, correlation_id: str | None = None) -> dict:
        user = self._user(user_id)
        target_id = data.get("target_employee_id") or user["employee_profile_id"]
        if not target_id:
            raise ValidationError("Il profilo del destinatario non è disponibile.")
        permission = "access-request.create.self" if target_id == user["employee_profile_id"] else "access-request.create.others"
        _require_permission(self.conn, user_id, permission)
        target = self.conn.execute("SELECT * FROM employee_profiles WHERE id=?", (target_id,)).fetchone()
        if not target:
            raise NotFoundError("Destinatario non trovato.")
        if target_id != user["employee_profile_id"]:
            resource = {
                "id": target_id, "employee_profile_id": target_id, "manager_employee_id": target["manager_employee_id"],
                "organization_unit_id": target["primary_organization_unit_id"], "company": target["company"],
            }
            authz = AuthorizationService(self.conn)
            if not (authz.can(user_id, permission, resource | {"type": "EmployeeProfile"}) or authz.can(user_id, permission, resource | {"type": "OrganizationUnit"})):
                raise ForbiddenError("Il destinatario non rientra nel tuo ambito di competenza.")
        profile = self.conn.execute(
            """SELECT p.*,g.code group_code,g.name group_name,g.configuration_version group_configuration_version
               FROM access_profiles p JOIN application_groups g ON g.id=p.application_group_id
               WHERE p.id=? AND p.status='ACTIVE' AND g.status='ACTIVE'""", (data["access_profile_id"],)
        ).fetchone()
        if not profile:
            raise ValidationError("Il profilo abilitativo non è disponibile.")
        processing = None
        if data_processing_id:
            processing = self.conn.execute("SELECT * FROM data_processings WHERE id=? AND status='ACTIVE'", (data_processing_id,)).fetchone()
            linked = self.conn.execute(
                "SELECT 1 FROM data_processing_access_profiles WHERE data_processing_id=? AND access_profile_id=?",
                (data_processing_id, profile["id"]),
            ).fetchone()
            if not processing or not linked:
                raise ValidationError("Il profilo abilitativo non è collegato al trattamento selezionato.")
        mappings = self.conn.execute(
            """SELECT gm.application_id,gm.display_order,m.application_role_id,a.code application_code,a.name application_name,
                      a.configuration_version,ar.code role_code,ar.name role_name
               FROM application_group_members gm JOIN applications a ON a.id=gm.application_id
               JOIN access_profile_application_roles m ON m.application_id=gm.application_id AND m.access_profile_id=?
               JOIN application_roles ar ON ar.id=m.application_role_id
               WHERE gm.application_group_id=? AND a.status='ACTIVE' AND ar.is_active=1
               ORDER BY gm.display_order,ar.display_order,ar.name""", (profile["id"], profile["application_group_id"])
        ).fetchall()
        application_ids = [row[0] for row in self.conn.execute(
            "SELECT application_id FROM application_group_members WHERE application_group_id=? ORDER BY display_order",
            (profile["application_group_id"],),
        )]
        if not application_ids or {row["application_id"] for row in mappings} != set(application_ids):
            raise ValidationError("Il profilo abilitativo non dispone di una mappatura completa.")
        mapping_snapshot = []
        for application_id in application_ids:
            rows = [dict(row) for row in mappings if row["application_id"] == application_id]
            mapping_snapshot.append({
                "application_id": application_id, "application_code": rows[0]["application_code"],
                "application_name": rows[0]["application_name"],
                "application_configuration_version": rows[0]["configuration_version"],
                "roles": [{"id": row["application_role_id"], "code": row["role_code"], "name": row["role_name"]} for row in rows],
            })
        profile_snapshot = {
            "id": profile["id"], "code": profile["code"], "name": profile["name"], "description": profile["description"],
            "configuration_version": profile["configuration_version"],
            "group": {"id": profile["application_group_id"], "code": profile["group_code"], "name": profile["group_name"]},
            "application_mappings": mapping_snapshot,
        }
        processing_snapshot = None
        if processing:
            processing_snapshot = {
                "id": processing["id"], "code": processing["code"], "name": processing["name"],
                "description": processing["description"], "configuration_version": processing["configuration_version"],
                "operational_owner_user_id": processing["operational_owner_user_id"], "access_profile": profile_snapshot,
            }
        request_id = new_uuid()
        insert(
            self.conn, "access_requests", id=request_id, request_number=self._next_request_number(), request_type="GRANT",
            requester_user_id=user_id, target_employee_id=target_id, status="DRAFT", general_reason=data.get("general_reason"),
            origin_channel="MANUAL", drafted_at=utcnow(), correlation_id=correlation_id,
            access_profile_id=profile["id"], access_profile_snapshot_json=profile_snapshot,
            data_processing_id=processing["id"] if processing else None, data_processing_snapshot_json=processing_snapshot,
        )
        common = {
            "organization_unit_ids": data.get("organization_unit_ids") or [], "purpose_ids": data.get("purpose_ids") or [],
            "specific_reason": data.get("general_reason"), "valid_from": data.get("valid_from"), "expires_at": data.get("expires_at"),
        }
        answers_by_application = data.get("answers_by_application") or {}
        for application in mapping_snapshot:
            self._create_request_item(request_id, common | {
                "application_id": application["application_id"], "role_ids": [role["id"] for role in application["roles"]],
                "answers": answers_by_application.get(application["application_id"], {}),
            })
        action = "DATA_PROCESSING_ACCESS_DRAFTED" if processing else "ACCESS_PROFILE_REQUEST_DRAFTED"
        functional_audit(self.conn, action, "AccessRequest", request_id, actor_id=user_id, correlation_id=correlation_id)
        self.conn.commit()
        if data.get("submit", False):
            if processing:
                return self._submit_data_processing_request(user_id, request_id, expected_version=1, correlation_id=correlation_id)
            return self.submit_request(user_id, request_id, expected_version=1, correlation_id=correlation_id)
        return self.request_detail(user_id, request_id, audit_read=False)

    def _submit_data_processing_request(self, user_id: str, request_id: str, *, expected_version: int, correlation_id: str | None = None) -> dict:
        request = self._request(request_id)
        if request["requester_user_id"] != user_id or request["status"] != "DRAFT":
            raise ForbiddenError("Solo il richiedente puÃ² inviare la bozza del trattamento.")
        if request["version"] != expected_version:
            raise ConflictError("La richiesta Ã¨ stata modificata da un altro utente.")
        processing = self.conn.execute("SELECT * FROM data_processings WHERE id=?", (request["data_processing_id"],)).fetchone()
        if not processing:
            raise ValidationError("Il trattamento dati non Ã¨ piÃ¹ disponibile.")
        changed = self.conn.execute(
            "UPDATE access_requests SET status='IN_PROGRESS',submitted_at=?,version=version+1,updated_at=CURRENT_TIMESTAMP WHERE id=? AND version=?",
            (utcnow(), request_id, expected_version),
        ).rowcount
        if not changed:
            raise ConflictError("Conflitto di versione.")
        self.conn.execute(
            """UPDATE access_request_items SET status='PENDING_APPROVAL',workflow_configuration_snapshot_json=?,version=version+1
               WHERE request_id=?""",
            (json.dumps([{"type": "DATA_PROCESSING_ACCESS_APPROVAL", "order": 1, "shared": True}, {"type": "TECHNICAL_EXECUTION", "order": 2}]), request_id),
        )
        step_id = insert(
            self.conn, "data_processing_approval_steps", request_id=request_id, data_processing_id=request["data_processing_id"],
            data_processing_role_id=request["data_processing_role_id"], access_profile_id=request["access_profile_id"],
            expected_approver_user_id=processing["operational_owner_user_id"],
            assigned_at=utcnow(), configuration_version=processing["configuration_version"],
        )
        approvers = {processing["operational_owner_user_id"]} | {r[0] for r in self.conn.execute(
            "SELECT user_id FROM data_processing_delegates WHERE data_processing_id=? AND status='ACTIVE' AND (valid_to IS NULL OR valid_to>=date('now'))",
            (processing["id"],),
        )}
        for approver_id in approvers:
            self._notify(approver_id, "DATA_PROCESSING_APPROVAL_REQUIRED", "Autorizzazione al trattamento richiesta", {"request_id": request_id, "step_id": step_id})
        functional_audit(self.conn, "DATA_PROCESSING_ACCESS_SUBMITTED", "AccessRequest", request_id, actor_id=user_id, correlation_id=correlation_id)
        self.conn.commit()
        return self.request_detail(user_id, request_id, audit_read=False)

    def create_request(self, user_id: str, data: dict, *, correlation_id: str | None = None) -> dict:
        user = self._user(user_id)
        target_id = data.get("target_employee_id") or user["employee_profile_id"]
        if not target_id:
            raise ValidationError("Il profilo del destinatario non è disponibile.")
        if target_id == user["employee_profile_id"]:
            _require_permission(self.conn, user_id, "access-request.create.self")
        else:
            _require_permission(self.conn, user_id, "access-request.create.others")
        target = self.conn.execute("SELECT * FROM employee_profiles WHERE id=?", (target_id,)).fetchone()
        if not target:
            raise NotFoundError("Destinatario non trovato.")
        if target_id != user["employee_profile_id"]:
            authz = AuthorizationService(self.conn)
            target_resource = {
                "id": target_id,
                "employee_profile_id": target_id,
                "manager_employee_id": target["manager_employee_id"],
                "organization_unit_id": target["primary_organization_unit_id"],
                "company": target["company"],
            }
            allowed = authz.can(user_id, "access-request.create.others", target_resource | {"type": "EmployeeProfile"})
            allowed = allowed or authz.can(user_id, "access-request.create.others", target_resource | {"type": "OrganizationUnit"})
            if not allowed:
                raise ForbiddenError("Il destinatario non rientra nel tuo ambito di competenza.")
        items = data.get("items") or []
        if not items:
            raise ValidationError("La richiesta deve contenere almeno un applicativo.")
        request_id = new_uuid()
        request_number = self._next_request_number()
        insert(
            self.conn,
            "access_requests",
            id=request_id,
            request_number=request_number,
            request_type="GRANT",
            requester_user_id=user_id,
            target_employee_id=target_id,
            status="DRAFT",
            general_reason=data.get("general_reason"),
            origin_channel="MANUAL",
            drafted_at=utcnow(),
            correlation_id=correlation_id,
        )
        for item in items:
            self._create_request_item(request_id, item)
        functional_audit(self.conn, "ACCESS_REQUEST_DRAFTED", "AccessRequest", request_id, actor_id=user_id, correlation_id=correlation_id)
        self.conn.commit()
        if data.get("submit", False):
            return self.submit_request(user_id, request_id, expected_version=1, correlation_id=correlation_id)
        return self.request_detail(user_id, request_id, audit_read=False)

    def submit_request(self, user_id: str, request_id: str, *, expected_version: int, correlation_id: str | None = None) -> dict:
        request = self._request(request_id)
        if request["data_processing_id"]:
            return self._submit_data_processing_request(user_id, request_id, expected_version=expected_version, correlation_id=correlation_id)
        if request["requester_user_id"] != user_id:
            raise ForbiddenError("Solo il richiedente può inviare la bozza.")
        if request["status"] != "DRAFT":
            raise ConflictError("La richiesta non è in bozza.")
        if request["version"] != expected_version:
            raise ConflictError("La richiesta è stata modificata da un altro utente.")
        items = self.conn.execute("SELECT * FROM access_request_items WHERE request_id=?", (request_id,)).fetchall()
        if not items:
            raise ValidationError("La richiesta deve contenere almeno un applicativo.")
        for item in items:
            self._instantiate_workflow(item)
        changed = self.conn.execute(
            "UPDATE access_requests SET status='IN_PROGRESS', submitted_at=?, version=version+1, updated_at=CURRENT_TIMESTAMP WHERE id=? AND version=?",
            (utcnow(), request_id, expected_version),
        ).rowcount
        if not changed:
            raise ConflictError("Conflitto di versione.")
        functional_audit(self.conn, "ACCESS_REQUEST_SUBMITTED", "AccessRequest", request_id, actor_id=user_id, correlation_id=correlation_id)
        self.conn.commit()
        for item in items:
            self._advance_item(item["id"], correlation_id=correlation_id)
        self._aggregate_request(request_id)
        self.conn.commit()
        return self.request_detail(user_id, request_id, audit_read=False)

    def list_requests(self, user_id: str, *, status: str | None = None, application_id: str | None = None, query: str = "", date_from: str | None = None, date_to: str | None = None, page: int = 1, page_size: int = 25) -> dict:
        conditions, values = ["1=1"], []
        if status:
            conditions.append("r.status=?"); values.append(status)
        if application_id:
            conditions.append("EXISTS(SELECT 1 FROM access_request_items xi WHERE xi.request_id=r.id AND xi.application_id=?)"); values.append(application_id)
        if query:
            term = f"%{query}%"
            conditions.append("(r.request_number LIKE ? OR e.first_name LIKE ? OR e.last_name LIKE ? OR EXISTS(SELECT 1 FROM access_request_items qi WHERE qi.request_id=r.id AND qi.application_name_snapshot LIKE ?))")
            values.extend([term, term, term, term])
        if date_from:
            conditions.append("date(r.created_at)>=date(?)"); values.append(date_from)
        if date_to:
            conditions.append("date(r.created_at)<=date(?)"); values.append(date_to)
        rows = self.conn.execute(
            f"""SELECT r.*, e.first_name, e.last_name, e.corporate_username
                FROM access_requests r JOIN employee_profiles e ON e.id=r.target_employee_id
                WHERE {' AND '.join(conditions)} ORDER BY r.created_at DESC""", values
        ).fetchall()
        visible = [r for r in rows if self._can_read_request(user_id, r["id"])]
        total = len(visible)
        start = max(page - 1, 0) * page_size
        result = []
        for row in visible[start:start + page_size]:
            data = dict(row)
            data["items"] = [dict(i) for i in self.conn.execute("SELECT id,application_id,application_name_snapshot,status,planned_execution_mode FROM access_request_items WHERE request_id=? ORDER BY application_name_snapshot", (row["id"],))]
            result.append(data)
        return {"items": result, "page": page, "page_size": page_size, "total": total}

    def request_detail(self, user_id: str, request_id: str, *, audit_read: bool = True) -> dict:
        if not self._can_read_request(user_id, request_id):
            raise ForbiddenError("Richiesta non visibile.")
        request = self.conn.execute(
            """SELECT r.*, e.employee_number, e.first_name, e.last_name, e.corporate_username,
                      e.corporate_email, e.phone, e.company, e.site, e.responsibility_center,
                      e.primary_organization_unit_id, ou.name organization_unit_name
               FROM access_requests r JOIN employee_profiles e ON e.id=r.target_employee_id
               LEFT JOIN organization_units ou ON ou.id=e.primary_organization_unit_id WHERE r.id=?""", (request_id,)
        ).fetchone()
        if not request:
            raise NotFoundError("Richiesta non trovata.")
        payload = dict(request)
        payload["data_processing_snapshot"] = json_value(payload.pop("data_processing_snapshot_json"), None)
        payload["access_profile_snapshot"] = json_value(payload.pop("access_profile_snapshot_json"), None)
        processing_approval = self.conn.execute(
            "SELECT * FROM data_processing_approval_steps WHERE request_id=?", (request_id,)
        ).fetchone()
        payload["data_processing_approval"] = dict(processing_approval) if processing_approval else None
        payload["items"] = [self._item_detail(i["id"]) for i in self.conn.execute("SELECT id FROM access_request_items WHERE request_id=? ORDER BY rowid", (request_id,))]
        if audit_read:
            functional_audit(self.conn, "ACCESS_REQUEST_VIEWED", "AccessRequest", request_id, actor_id=user_id, correlation_id=request["correlation_id"])
            self.conn.commit()
        return payload

    def decide_approval(self, user_id: str, step_id: str, *, decision: str, note: str | None, expected_item_version: int, correlation_id: str | None = None) -> dict:
        step = self.conn.execute(
            """SELECT s.*, i.application_id, i.version item_version, i.request_id, i.status item_status
               FROM approval_steps s JOIN access_request_items i ON i.id=s.item_id WHERE s.id=?""", (step_id,)
        ).fetchone()
        if not step:
            processing_step = self.conn.execute("SELECT * FROM data_processing_approval_steps WHERE id=?", (step_id,)).fetchone()
            if processing_step:
                return self._decide_data_processing_approval(
                    user_id, processing_step, decision=decision, note=note,
                    expected_version=expected_item_version, correlation_id=correlation_id,
                )
            raise NotFoundError("Passo approvativo non trovato.")
        if step["status"] != "PENDING" or step["item_version"] != expected_item_version:
            raise ConflictError("Il passo è già stato elaborato o la richiesta è cambiata.")
        previous = self.conn.execute("SELECT 1 FROM approval_steps WHERE item_id=? AND step_order<? AND status!='APPROVED'", (step["item_id"], step["step_order"])).fetchone()
        if previous:
            raise ConflictError("Un passo precedente non è ancora concluso.")
        permission = "access-request.approve.processing" if step["approval_type"] == "DATA_PROCESSING_APPROVAL" else "access-request.approve.application"
        if step["approval_type"] == "DIGITAL_SIGNATURE":
            request = self._request(step["request_id"])
            if request["requester_user_id"] != user_id:
                raise ForbiddenError("La firma spetta al richiedente.")
        elif step["approval_type"] == "DATA_PROCESSING_APPROVAL":
            authz = AuthorizationService(self.conn)
            purposes = [r[0] for r in self.conn.execute("SELECT purpose_id FROM access_request_item_purposes WHERE item_id=?", (step["item_id"],))]
            units = [r[0] for r in self.conn.execute("SELECT organization_unit_id FROM access_request_item_organization_units WHERE item_id=?", (step["item_id"],))]
            allowed_scope = any(authz.can(user_id, permission, {"type": "DataProcessingPurpose", "id": value, "purpose_id": value}) for value in purposes)
            allowed_scope = allowed_scope or any(authz.can(user_id, permission, {"type": "OrganizationUnit", "id": value, "organization_unit_id": value}) for value in units)
            if not allowed_scope:
                raise ForbiddenError("La richiesta non rientra nel tuo ambito di trattamento.")
        else:
            _require_permission(self.conn, user_id, permission, {"type": "Application", "id": step["application_id"], "application_id": step["application_id"]})
        allowed = {"APPROVE": "APPROVED", "REJECT": "REJECTED", "RETURN": "RETURNED_FOR_CHANGES", "SIGN": "APPROVED"}
        if decision not in allowed:
            raise ValidationError("Decisione non valida.")
        if decision in {"REJECT", "RETURN"} and not note:
            raise ValidationError("La nota è obbligatoria per rifiuto o richiesta di integrazione.")
        if step["approval_type"] == "DIGITAL_SIGNATURE" and decision not in {"SIGN", "REJECT"}:
            raise ValidationError("Il passo richiede firma o rifiuto.")
        status = allowed[decision]
        changed = self.conn.execute(
            "UPDATE approval_steps SET status=?,actual_approver_user_id=?,decided_at=?,outcome=?,note=? WHERE id=? AND status='PENDING'",
            (status, user_id, utcnow(), decision, note, step_id),
        ).rowcount
        if not changed:
            raise ConflictError("Il passo è stato elaborato da un altro utente.")
        self.conn.execute("UPDATE access_request_items SET version=version+1 WHERE id=? AND version=?", (step["item_id"], expected_item_version))
        if step["approval_type"] == "DIGITAL_SIGNATURE" and decision == "SIGN":
            digest = hashlib.sha256(f"{step['request_id']}:{step_id}".encode()).hexdigest()
            signed = self.adapters.signature.sign(user_id=user_id, document_hash=digest)
            insert(self.conn, "digital_signatures", access_request_id=step["request_id"], approval_step_id=step_id, signer_user_id=user_id, requested_at=step["assigned_at"] or utcnow(), signed_at=utcnow(), verification_metadata_json={"simulated": True}, **signed)
        if status == "REJECTED":
            self.conn.execute("UPDATE access_request_items SET status='REJECTED', completed_at=? WHERE id=?", (utcnow(), step["item_id"]))
        elif status == "RETURNED_FOR_CHANGES":
            self.conn.execute("UPDATE access_request_items SET status='DRAFT' WHERE id=?", (step["item_id"],))
        functional_audit(self.conn, f"APPROVAL_{decision}", "ApprovalStep", step_id, actor_id=user_id, correlation_id=correlation_id, reason=note)
        self.conn.commit()
        if status == "APPROVED":
            self._advance_item(step["item_id"], correlation_id=correlation_id)
        self._aggregate_request(step["request_id"])
        self.conn.commit()
        return self.request_detail(user_id, step["request_id"], audit_read=False)

    def _decide_data_processing_approval(self, user_id: str, step, *, decision: str, note: str | None, expected_version: int, correlation_id: str | None = None) -> dict:
        if step["status"] != "PENDING" or step["version"] != expected_version:
            raise ConflictError("L'autorizzazione Ã¨ giÃ  stata elaborata o la richiesta Ã¨ cambiata.")
        _require_permission(self.conn, user_id, "data-processing.approve")
        is_owner = self.conn.execute(
            "SELECT 1 FROM data_processings WHERE id=? AND operational_owner_user_id=?", (step["data_processing_id"], user_id)
        ).fetchone()
        is_delegate = self.conn.execute(
            """SELECT 1 FROM data_processing_delegates WHERE data_processing_id=? AND user_id=? AND status='ACTIVE'
               AND valid_from<=CURRENT_TIMESTAMP AND (valid_to IS NULL OR valid_to>=CURRENT_TIMESTAMP)""",
            (step["data_processing_id"], user_id),
        ).fetchone()
        if not (is_owner or is_delegate):
            raise ForbiddenError("Non sei responsabile o delegato di questo trattamento.")
        allowed = {"APPROVE": "APPROVED", "REJECT": "REJECTED", "RETURN": "RETURNED_FOR_CHANGES"}
        if decision not in allowed:
            raise ValidationError("Decisione non valida per l'autorizzazione al trattamento.")
        if decision in {"REJECT", "RETURN"} and not note:
            raise ValidationError("La nota Ã¨ obbligatoria per rifiuto o richiesta di integrazione.")
        changed = self.conn.execute(
            """UPDATE data_processing_approval_steps SET status=?,actual_approver_user_id=?,decided_at=?,outcome=?,note=?,version=version+1
               WHERE id=? AND status='PENDING' AND version=?""",
            (allowed[decision], user_id, utcnow(), decision, note, step["id"], expected_version),
        ).rowcount
        if not changed:
            raise ConflictError("L'autorizzazione Ã¨ stata elaborata da un altro utente.")
        item_ids = [r[0] for r in self.conn.execute("SELECT id FROM access_request_items WHERE request_id=? ORDER BY rowid", (step["request_id"],))]
        if decision == "APPROVE":
            functional_audit(
                self.conn, "DATA_PROCESSING_ACCESS_APPROVED", "DataProcessingApproval", step["id"], actor_id=user_id,
                correlation_id=correlation_id, reason=note, metadata={"generated_application_requests": len(item_ids)},
            )
            self.conn.commit()
            for item_id in item_ids:
                self._advance_item(item_id, correlation_id=correlation_id)
        elif decision == "REJECT":
            self.conn.execute("UPDATE access_request_items SET status='REJECTED',completed_at=?,version=version+1 WHERE request_id=?", (utcnow(), step["request_id"]))
            functional_audit(self.conn, "DATA_PROCESSING_ACCESS_REJECTED", "DataProcessingApproval", step["id"], actor_id=user_id, correlation_id=correlation_id, reason=note)
        else:
            self.conn.execute("UPDATE access_request_items SET status='DRAFT',version=version+1 WHERE request_id=?", (step["request_id"],))
            self.conn.execute("UPDATE access_requests SET status='DRAFT',completed_at=NULL,version=version+1 WHERE id=?", (step["request_id"],))
            functional_audit(self.conn, "DATA_PROCESSING_ACCESS_RETURNED", "DataProcessingApproval", step["id"], actor_id=user_id, correlation_id=correlation_id, reason=note)
        self._aggregate_request(step["request_id"])
        self.conn.commit()
        return self.request_detail(user_id, step["request_id"], audit_read=False)

    def approval_queue(self, user_id: str) -> list[dict]:
        authz = AuthorizationService(self.conn)
        rows = self.conn.execute(
            """SELECT s.*,i.application_id,i.application_name_snapshot,i.version item_version,i.request_id,
                      r.request_number,e.first_name,e.last_name
               FROM approval_steps s JOIN access_request_items i ON i.id=s.item_id
               JOIN access_requests r ON r.id=i.request_id JOIN employee_profiles e ON e.id=r.target_employee_id
               WHERE s.status='PENDING' AND NOT EXISTS(
                 SELECT 1 FROM approval_steps p WHERE p.item_id=s.item_id AND p.step_order<s.step_order AND p.status!='APPROVED'
               ) ORDER BY s.assigned_at,r.created_at"""
        ).fetchall()
        visible = []
        for row in rows:
            if row["approval_type"] == "DATA_PROCESSING_APPROVAL":
                allowed = self._can_approve_processing(user_id, row["item_id"])
            elif row["approval_type"] == "APPLICATION_APPROVAL":
                allowed = authz.can(user_id, "access-request.approve.application", {"type": "Application", "id": row["application_id"], "application_id": row["application_id"]})
            else:
                allowed = self._request(row["request_id"])["requester_user_id"] == user_id
            if allowed:
                visible.append(dict(row))
        if authz.has_permission(user_id, "data-processing.approve"):
            processing_rows = self.conn.execute(
                """SELECT s.id,s.request_id,s.status,s.assigned_at,s.version item_version,
                          'DATA_PROCESSING_ACCESS_APPROVAL' approval_type,dp.id data_processing_id,
                          dp.name application_name_snapshot,r.request_number,e.first_name,e.last_name
                   FROM data_processing_approval_steps s JOIN data_processings dp ON dp.id=s.data_processing_id
                   JOIN access_requests r ON r.id=s.request_id JOIN employee_profiles e ON e.id=r.target_employee_id
                   WHERE s.status='PENDING' ORDER BY s.assigned_at"""
            ).fetchall()
            for row in processing_rows:
                owner = self.conn.execute("SELECT 1 FROM data_processings WHERE id=? AND operational_owner_user_id=?", (row["data_processing_id"], user_id)).fetchone()
                delegate = self.conn.execute(
                    """SELECT 1 FROM data_processing_delegates WHERE data_processing_id=? AND user_id=? AND status='ACTIVE'
                       AND valid_from<=CURRENT_TIMESTAMP AND (valid_to IS NULL OR valid_to>=CURRENT_TIMESTAMP)""",
                    (row["data_processing_id"], user_id),
                ).fetchone()
                if owner or delegate:
                    visible.append(dict(row))
        visible.sort(key=lambda row: row.get("assigned_at") or "")
        return visible

    def resubmit_item(self, user_id: str, item_id: str, *, answers: dict, expected_item_version: int, correlation_id: str | None = None) -> dict:
        item = self.conn.execute(
            """SELECT i.*,r.requester_user_id,r.id request_id FROM access_request_items i
               JOIN access_requests r ON r.id=i.request_id WHERE i.id=?""", (item_id,)
        ).fetchone()
        if not item:
            raise NotFoundError("Elemento della richiesta non trovato.")
        if item["requester_user_id"] != user_id:
            raise ForbiddenError("Solo il richiedente può integrare i dati.")
        if item["status"] != "DRAFT" or item["version"] != expected_item_version:
            raise ConflictError("L'elemento non è modificabile o è stato aggiornato.")
        returned = self.conn.execute("SELECT 1 FROM approval_steps WHERE item_id=? AND status='RETURNED_FOR_CHANGES'", (item_id,)).fetchone()
        if not returned:
            raise ConflictError("L'elemento non risulta restituito per integrazione.")
        fields = self.conn.execute("SELECT * FROM application_form_fields WHERE application_id=? AND configuration_version=? AND is_active=1 ORDER BY display_order", (item["application_id"], item["application_configuration_version"])).fetchall()
        self._validate_answers(fields, answers)
        changed = self.conn.execute(
            "UPDATE access_request_items SET status='PENDING_APPROVAL',version=version+1 WHERE id=? AND version=?",
            (item_id, expected_item_version),
        ).rowcount
        if not changed:
            raise ConflictError("Conflitto di versione.")
        self.conn.execute("UPDATE application_form_submissions SET answers_json=?,searchable_attributes_json=?,submitted_at=? WHERE item_id=?", (json.dumps(answers, sort_keys=True), json.dumps({k:v for k,v in answers.items() if isinstance(v,(str,int,float,bool))}, sort_keys=True), utcnow(), item_id))
        self.conn.execute("UPDATE approval_steps SET status='PENDING',actual_approver_user_id=NULL,decided_at=NULL,outcome=NULL,note=NULL WHERE item_id=?", (item_id,))
        self.conn.execute("UPDATE access_requests SET status='IN_PROGRESS',completed_at=NULL,version=version+1,updated_at=CURRENT_TIMESTAMP WHERE id=?", (item["request_id"],))
        functional_audit(self.conn, "ACCESS_REQUEST_ITEM_RESUBMITTED", "AccessRequestItem", item_id, actor_id=user_id, correlation_id=correlation_id)
        self.conn.commit()
        self._advance_item(item_id, correlation_id=correlation_id)
        self._aggregate_request(item["request_id"])
        self.conn.commit()
        return self.request_detail(user_id, item["request_id"], audit_read=False)

    def technical_queue(self, user_id: str) -> list[dict]:
        _require_permission(self.conn, user_id, "technical-execution.read")
        rows = self.conn.execute(
            """SELECT te.*, i.application_id, i.application_name_snapshot, i.request_id,
                      r.request_number, e.first_name, e.last_name
               FROM technical_executions te JOIN access_request_items i ON i.id=te.item_id
               JOIN access_requests r ON r.id=i.request_id JOIN employee_profiles e ON e.id=r.target_employee_id
               WHERE te.status IN ('PENDING','TAKEN','ERROR') ORDER BY te.started_at, r.created_at"""
        ).fetchall()
        authz = AuthorizationService(self.conn)
        return [dict(r) for r in rows if authz.can(user_id, "technical-execution.read", {"type": "Application", "id": r["application_id"], "application_id": r["application_id"]})]

    def take_execution(self, user_id: str, execution_id: str, *, correlation_id: str | None = None) -> dict:
        execution = self._execution(execution_id)
        _require_permission(self.conn, user_id, "technical-execution.assign.self", {"type": "Application", "id": execution["application_id"], "application_id": execution["application_id"]})
        if execution["status"] not in {"PENDING", "ERROR"}:
            raise ConflictError("Esecuzione non disponibile per la presa in carico.")
        self.conn.execute("UPDATE technical_executions SET status='TAKEN', assigned_technician_user_id=?, taken_at=? WHERE id=?", (user_id, utcnow(), execution_id))
        self.conn.execute("UPDATE access_request_items SET status='IN_MANUAL_EXECUTION',version=version+1 WHERE id=?", (execution["item_id"],))
        functional_audit(self.conn, "TECHNICAL_EXECUTION_TAKEN", "TechnicalExecution", execution_id, actor_id=user_id, correlation_id=correlation_id)
        self.conn.commit()
        return row_dict(self.conn.execute("SELECT * FROM technical_executions WHERE id=?", (execution_id,)).fetchone())

    def complete_execution(self, user_id: str, execution_id: str, *, success: bool, notes: str | None, correlation_id: str | None = None) -> dict:
        execution = self._execution(execution_id)
        _require_permission(self.conn, user_id, "technical-execution.complete", {"type": "Application", "id": execution["application_id"], "application_id": execution["application_id"]})
        if execution["execution_mode"] != "MANUAL" or execution["status"] not in {"PENDING", "TAKEN", "ERROR"}:
            raise ConflictError("Esecuzione non completabile manualmente.")
        status = "SUCCEEDED" if success else "FAILED"
        self.conn.execute(
            "UPDATE technical_executions SET status=?,executor_user_id=?,started_at=COALESCE(started_at,?),finished_at=?,outcome=?,technical_notes=? WHERE id=?",
            (status, user_id, utcnow(), utcnow(), status, notes, execution_id),
        )
        if success:
            self._finish_successful_execution(execution["item_id"], execution_id, executor_id=user_id)
        else:
            self.conn.execute("UPDATE access_request_items SET status='INTEGRATION_ERROR',version=version+1 WHERE id=?", (execution["item_id"],))
        functional_audit(self.conn, "TECHNICAL_EXECUTION_COMPLETED", "TechnicalExecution", execution_id, actor_id=user_id, correlation_id=correlation_id, outcome="SUCCESS" if success else "FAILURE", reason=notes)
        self._aggregate_request(execution["request_id"])
        self.conn.commit()
        return self.request_detail(user_id, execution["request_id"], audit_read=False)

    def retry_automatic_execution(self, user_id: str, execution_id: str, *, fallback_to_manual: bool = False, correlation_id: str | None = None) -> dict:
        execution = self._execution(execution_id)
        _require_permission(self.conn, user_id, "technical-execution.complete", {"type": "Application", "id": execution["application_id"], "application_id": execution["application_id"]})
        if execution["status"] != "ERROR":
            raise ConflictError("Solo un'esecuzione in errore può essere ritentata.")
        if fallback_to_manual:
            manual_id = self._create_manual_execution(execution["item_id"], operation=execution["operation_type"])
            self.conn.execute("UPDATE access_request_items SET status='PENDING_TECHNICAL_EXECUTION',version=version+1 WHERE id=?", (execution["item_id"],))
            self.conn.commit()
            return {"execution_id": manual_id, "mode": "MANUAL"}
        self._run_automatic(execution["item_id"], operation=execution["operation_type"], correlation_id=correlation_id)
        self._aggregate_request(execution["request_id"])
        self.conn.commit()
        return self.request_detail(user_id, execution["request_id"], audit_read=False)

    def list_grants(self, user_id: str, *, status: str | None = None, employee_id: str | None = None, application_id: str | None = None) -> list[dict]:
        where, values = ["1=1"], []
        if status:
            where.append("g.status=?"); values.append(status)
        if employee_id:
            where.append("g.employee_profile_id=?"); values.append(employee_id)
        if application_id:
            where.append("g.application_id=?"); values.append(application_id)
        rows = self.conn.execute(
            f"""SELECT g.*, e.first_name,e.last_name,e.employee_number,e.manager_employee_id,e.primary_organization_unit_id,e.company,
                       a.name application_name,a.code application_code,
                       ar.name role_name,ou.name organization_unit_name,dp.name purpose_name
                FROM access_grants g JOIN employee_profiles e ON e.id=g.employee_profile_id
                JOIN applications a ON a.id=g.application_id JOIN application_roles ar ON ar.id=g.role_id
                LEFT JOIN organization_units ou ON ou.id=g.organization_unit_id
                LEFT JOIN data_processing_purposes dp ON dp.id=g.purpose_id
                WHERE {' AND '.join(where)} ORDER BY e.last_name,a.name,ar.name""", values
        ).fetchall()
        return [dict(r) for r in rows if self._can_read_grant(user_id, r)]

    def revoke_grant(self, user_id: str, grant_id: str, *, reason: str, origin: str = "MANUAL", correlation_id: str | None = None) -> dict:
        grant = self.conn.execute("SELECT g.*,a.code application_code,a.name application_name,a.configuration_version,a.provisioning_mode FROM access_grants g JOIN applications a ON a.id=g.application_id WHERE g.id=?", (grant_id,)).fetchone()
        if not grant:
            raise NotFoundError("Abilitazione non trovata.")
        if grant["status"] != "ACTIVE":
            raise ConflictError("L'abilitazione non è attiva.")
        if user_id:
            authz = AuthorizationService(self.conn)
            allowed = authz.has_permission(user_id, "job.execute")
            if authz.has_permission(user_id, "access-revocation.create"):
                allowed = allowed or authz.can(user_id, "access-revocation.create", {"type": "Application", "id": grant["application_id"], "application_id": grant["application_id"]})
                allowed = allowed or grant["employee_profile_id"] == self._user(user_id)["employee_profile_id"]
                employee = self.conn.execute("SELECT id,manager_employee_id,primary_organization_unit_id,company FROM employee_profiles WHERE id=?", (grant["employee_profile_id"],)).fetchone()
                employee_resource = {"type": "EmployeeProfile", "id": employee["id"], "employee_profile_id": employee["id"], "manager_employee_id": employee["manager_employee_id"], "organization_unit_id": employee["primary_organization_unit_id"], "company": employee["company"]}
                allowed = allowed or authz.can(user_id, "access-revocation.create", employee_resource)
            if not allowed:
                raise ForbiddenError("Non sei autorizzato a revocare l'abilitazione.")
        request_id = insert(
            self.conn, "access_requests", request_number=self._next_request_number(), request_type="REVOKE",
            requester_user_id=user_id or self._system_user_id(), target_employee_id=grant["employee_profile_id"], status="IN_PROGRESS",
            general_reason=reason, origin_channel="AUTOMATIC_PROCESS" if origin != "MANUAL" else "MANUAL", submitted_at=utcnow(), correlation_id=correlation_id,
        )
        item_id = insert(
            self.conn, "access_request_items", request_id=request_id, application_id=grant["application_id"], status="REVOCATION_PENDING",
            specific_reason=reason, valid_from=today(), application_configuration_version=grant["configuration_version"],
            application_code_snapshot=grant["application_code"], application_name_snapshot=grant["application_name"], planned_execution_mode=grant["provisioning_mode"],
        )
        revocation_id = insert(self.conn, "access_revocations", access_grant_id=grant_id, revocation_item_id=item_id, reason=reason, origin=origin, status="PENDING", requested_at=utcnow())
        functional_audit(self.conn, "ACCESS_REVOCATION_REQUESTED", "AccessRevocation", revocation_id, actor_id=user_id, correlation_id=correlation_id, reason=reason)
        self.conn.commit()
        if grant["provisioning_mode"] == "AUTOMATIC":
            self._run_automatic(item_id, operation="REVOKE", correlation_id=correlation_id)
        else:
            self._create_manual_execution(item_id, operation="REVOKE")
            self.conn.execute("UPDATE access_request_items SET status='PENDING_TECHNICAL_EXECUTION' WHERE id=?", (item_id,))
        self.conn.commit()
        return {"request_id": request_id, "revocation_id": revocation_id, "item_id": item_id}

    def run_termination_job(self, user_id: str, *, correlation_id: str | None = None) -> dict:
        _require_permission(self.conn, user_id, "job.execute")
        rows = self.conn.execute(
            """SELECT DISTINCT g.id FROM access_grants g JOIN employee_profiles e ON e.id=g.employee_profile_id
               WHERE g.status='ACTIVE' AND (e.relationship_status!='ACTIVE' OR (e.relationship_end_date IS NOT NULL AND date(e.relationship_end_date)<=date('now')))
               AND NOT EXISTS(SELECT 1 FROM access_revocations ar WHERE ar.access_grant_id=g.id AND ar.status IN ('PENDING','IN_PROGRESS','COMPLETED'))"""
        ).fetchall()
        created, errors = [], []
        for row in rows:
            try:
                created.append(self.revoke_grant(user_id, row["id"], reason="Revoca automatica per cessazione", origin="TERMINATION", correlation_id=correlation_id))
            except DomainError as exc:
                errors.append({"grant_id": row["id"], "error": str(exc)})
        functional_audit(self.conn, "TERMINATION_JOB_COMPLETED", "IntegrationJob", correlation_id or "manual", actor_id=user_id, correlation_id=correlation_id, metadata={"created": len(created), "errors": len(errors)})
        self.conn.commit()
        return {"created": created, "errors": errors, "processed": len(rows)}

    def run_expiration_job(self, user_id: str, *, correlation_id: str | None = None) -> dict:
        _require_permission(self.conn, user_id, "job.execute")
        rows = self.conn.execute("SELECT id FROM access_grants WHERE status='ACTIVE' AND expires_at IS NOT NULL AND date(expires_at)<date('now')").fetchall()
        for row in rows:
            self.conn.execute("UPDATE access_grants SET status='EXPIRED',version=version+1 WHERE id=?", (row["id"],))
            functional_audit(self.conn, "ACCESS_GRANT_EXPIRED", "AccessGrant", row["id"], actor_id=None, correlation_id=correlation_id)
        self.conn.commit()
        return {"expired": len(rows)}

    def notifications(self, user_id: str, *, unread_only: bool = False) -> list[dict]:
        _require_permission(self.conn, user_id, "notification.read.self")
        extra = "AND read_at IS NULL" if unread_only else ""
        return [dict(r) | {"payload": json_value(r["payload_json"], {})} for r in self.conn.execute(f"SELECT * FROM notifications WHERE recipient_user_id=? {extra} ORDER BY sent_at DESC,scheduled_at DESC", (user_id,))]

    def mark_notification_read(self, user_id: str, notification_id: str) -> None:
        _require_permission(self.conn, user_id, "notification.read.self")
        changed = self.conn.execute("UPDATE notifications SET read_at=? WHERE id=? AND recipient_user_id=?", (utcnow(), notification_id, user_id)).rowcount
        if not changed:
            raise NotFoundError("Notifica non trovata.")
        self.conn.commit()

    def audit_logs(self, user_id: str, *, query: str = "", outcome: str | None = None, limit: int = 200) -> list[dict]:
        _require_permission(self.conn, user_id, "audit.read")
        conditions, values = ["1=1"], []
        if query:
            term = f"%{query}%"; conditions.append("(action LIKE ? OR entity_type LIKE ? OR entity_id LIKE ?)"); values.extend([term,term,term])
        if outcome:
            conditions.append("outcome=?"); values.append(outcome)
        values.append(limit)
        return [dict(r) | {"metadata": json_value(r["metadata_json"], {})} for r in self.conn.execute(f"SELECT * FROM audit_logs WHERE {' AND '.join(conditions)} ORDER BY occurred_at DESC LIMIT ?", values)]

    def audit_csv(self, user_id: str) -> str:
        _require_permission(self.conn, user_id, "audit.export")
        rows = self.audit_logs(user_id, limit=10_000)
        output = io.StringIO()
        fields = ["occurred_at", "actor_id", "action", "entity_type", "entity_id", "outcome", "reason", "correlation_id"]
        writer = csv.DictWriter(output, fieldnames=fields, extrasaction="ignore")
        writer.writeheader(); writer.writerows(rows)
        return output.getvalue()

    def report_summary(self, user_id: str) -> dict:
        _require_permission(self.conn, user_id, "report.read")
        scalar = lambda sql: self.conn.execute(sql).fetchone()[0]
        return {
            "open_requests": scalar("SELECT count(*) FROM access_requests WHERE status IN ('DRAFT','SUBMITTED','IN_PROGRESS','ERROR')"),
            "pending_approvals": scalar("SELECT count(*) FROM approval_steps WHERE status='PENDING'"),
            "pending_technical_executions": scalar("SELECT count(*) FROM technical_executions WHERE status IN ('PENDING','TAKEN','ERROR')"),
            "active_grants": scalar("SELECT count(*) FROM access_grants WHERE status='ACTIVE'"),
            "pending_revocations": scalar("SELECT count(*) FROM access_revocations WHERE status IN ('PENDING','IN_PROGRESS')"),
            "integration_errors": scalar("SELECT count(*) FROM technical_executions WHERE status='ERROR'"),
            "requests_by_status": [dict(r) for r in self.conn.execute("SELECT status,count(*) count FROM access_requests GROUP BY status ORDER BY status")],
            "grants_by_application": [dict(r) for r in self.conn.execute("SELECT a.name application,count(*) count FROM access_grants g JOIN applications a ON a.id=g.application_id WHERE g.status='ACTIVE' GROUP BY a.id ORDER BY count DESC")],
        }

    def dashboard(self, user_id: str) -> dict:
        authz = AuthorizationService(self.conn)
        result = {"my_requests": self.list_requests(user_id, page_size=5), "permissions": authz.permissions(user_id)}
        if authz.has_permission(user_id, "technical-execution.read"):
            result["technical_queue"] = self.technical_queue(user_id)[:5]
        if authz.has_permission(user_id, "report.read"):
            result["summary"] = self.report_summary(user_id)
        if authz.has_permission(user_id, "notification.read.self"):
            result["notifications"] = self.notifications(user_id, unread_only=True)[:5]
        return result

    def _create_request_item(self, request_id: str, data: dict) -> str:
        app = self.conn.execute("SELECT * FROM applications WHERE id=? AND status='ACTIVE'", (data["application_id"],)).fetchone()
        if not app:
            raise ValidationError("Applicativo non disponibile.")
        role_ids = data.get("role_ids") or []
        if not role_ids:
            raise ValidationError(f"Seleziona almeno un ruolo per {app['name']}.")
        schema_rows = self.conn.execute("SELECT * FROM application_form_fields WHERE application_id=? AND configuration_version=? AND is_active=1 ORDER BY display_order", (app["id"], app["configuration_version"])).fetchall()
        answers = data.get("answers") or {}
        self._validate_answers(schema_rows, answers)
        expires_at = data.get("expires_at")
        if expires_at and not app["allows_temporary_grants"]:
            raise ValidationError(f"{app['name']} non consente abilitazioni temporanee.")
        item_id = insert(
            self.conn, "access_request_items", request_id=request_id, application_id=app["id"], status="DRAFT",
            specific_reason=data.get("specific_reason"), valid_from=data.get("valid_from") or today(), expires_at=expires_at,
            application_configuration_version=app["configuration_version"], application_code_snapshot=app["code"],
            application_name_snapshot=app["name"], planned_execution_mode=app["provisioning_mode"],
        )
        for role_id in role_ids:
            add_request_item_role(self.conn, item_id, role_id)
        for organization_unit_id in data.get("organization_unit_ids", []):
            ou = self.conn.execute("SELECT * FROM organization_units WHERE id=? AND is_active=1", (organization_unit_id,)).fetchone()
            if not ou:
                raise ValidationError("Unità organizzativa non valida.")
            insert(self.conn, "access_request_item_organization_units", item_id=item_id, organization_unit_id=ou["id"], organization_unit_code_snapshot=ou["code"], organization_unit_name_snapshot=ou["name"])
        for purpose_id in data.get("purpose_ids", []):
            purpose = self.conn.execute("SELECT * FROM data_processing_purposes WHERE id=? AND status='ACTIVE'", (purpose_id,)).fetchone()
            if not purpose:
                raise ValidationError("Finalità di trattamento non valida.")
            insert(self.conn, "access_request_item_purposes", item_id=item_id, purpose_id=purpose["id"], purpose_code_snapshot=purpose["code"], purpose_name_snapshot=purpose["name"])
        schema = {"fields": [CatalogService._field_payload(r) for r in schema_rows]}
        insert(self.conn, "application_form_submissions", item_id=item_id, schema_version=app["configuration_version"], schema_snapshot_json=schema, answers_json=answers, searchable_attributes_json={k: v for k, v in answers.items() if isinstance(v, (str, int, float, bool))})
        return item_id

    @staticmethod
    def _validate_answers(fields, answers: dict) -> None:
        errors = []
        for row in fields:
            visibility = json_value(row["visibility_rules_json"], {})
            depends_on = visibility.get("field")
            if depends_on and answers.get(depends_on) != visibility.get("equals"):
                continue
            value = answers.get(row["field_key"])
            if row["is_required"] and (value is None or value == "" or value == []):
                errors.append(f"{row['label']}: campo obbligatorio")
            options = json_value(row["options_json"], {})
            allowed = options.get("values") or options.get("options")
            if value not in (None, "", []) and allowed:
                values = value if isinstance(value, list) else [value]
                if any(v not in allowed for v in values):
                    errors.append(f"{row['label']}: valore non ammesso")
            rules = json_value(row["validation_rules_json"], {})
            if isinstance(value, str) and rules.get("maxLength") and len(value) > int(rules["maxLength"]):
                errors.append(f"{row['label']}: lunghezza massima superata")
        if errors:
            raise ValidationError("; ".join(errors))

    def _instantiate_workflow(self, item) -> None:
        workflow = self.conn.execute(
            """SELECT wt.* FROM workflow_templates wt JOIN application_workflows aw ON aw.workflow_template_id=wt.id
               WHERE aw.application_id=? AND aw.is_active=1 ORDER BY wt.configuration_version DESC LIMIT 1""", (item["application_id"],)
        ).fetchone()
        if workflow:
            definitions = self.conn.execute("SELECT * FROM workflow_step_definitions WHERE workflow_template_id=? ORDER BY step_order", (workflow["id"],)).fetchall()
        else:
            app = self.conn.execute("SELECT * FROM applications WHERE id=?", (item["application_id"],)).fetchone()
            raw = CatalogService._default_workflow(dict(app))
            definitions = [{"step_type": x["type"], "step_order": n, "approver_rule": x.get("approver_rule"), "is_required": 1, "configuration_json": "{}"} for n, x in enumerate(raw, 1)]
        if not self.conformia_enabled:
            definitions = [definition for definition in definitions if definition["step_type"] != "DATA_PROCESSING_APPROVAL"]
        snapshot = [{"type": d["step_type"], "order": d["step_order"], "approver_rule": d["approver_rule"], "required": bool(d["is_required"])} for d in definitions]
        self.conn.execute("UPDATE access_request_items SET workflow_template_id=?,workflow_configuration_snapshot_json=?,status='PENDING_APPROVAL' WHERE id=?", (workflow["id"] if workflow else None, json.dumps(snapshot), item["id"]))
        for definition in definitions:
            if definition["step_type"] == "TECHNICAL_EXECUTION":
                continue
            insert(
                self.conn, "approval_steps", item_id=item["id"], approval_type=definition["step_type"], step_order=definition["step_order"],
                status="PENDING", approver_rule=definition["approver_rule"], assigned_at=utcnow(), workflow_configuration_version=workflow["configuration_version"] if workflow else item["application_configuration_version"],
            )

    def _advance_item(self, item_id: str, *, correlation_id: str | None = None) -> None:
        item = self.conn.execute("SELECT i.*,r.requester_user_id FROM access_request_items i JOIN access_requests r ON r.id=i.request_id WHERE i.id=?", (item_id,)).fetchone()
        if not item or item["status"] in {"REJECTED", "DRAFT", "COMPLETED", "REVOKED"}:
            return
        pending = self.conn.execute("SELECT * FROM approval_steps WHERE item_id=? AND status='PENDING' ORDER BY step_order LIMIT 1", (item_id,)).fetchone()
        if pending:
            if pending["approval_type"] == "DIGITAL_SIGNATURE":
                self.conn.execute("UPDATE access_request_items SET status='PENDING_SIGNATURE' WHERE id=?", (item_id,))
                self._notify(item["requester_user_id"], "SIGNATURE_REQUIRED", "Firma richiesta", {"item_id": item_id, "step_id": pending["id"]})
            else:
                self.conn.execute("UPDATE access_request_items SET status='PENDING_APPROVAL' WHERE id=?", (item_id,))
                self._notify_approvers(item["application_id"], pending["approval_type"], item_id, pending["id"])
            self.conn.commit(); return
        if item["planned_execution_mode"] == "AUTOMATIC":
            self._run_automatic(item_id, operation="GRANT", correlation_id=correlation_id)
        elif item["planned_execution_mode"] == "MIXED":
            self._run_automatic(item_id, operation="GRANT", correlation_id=correlation_id, require_verification=True)
        else:
            self._create_manual_execution(item_id, operation="GRANT")
            self.conn.execute("UPDATE access_request_items SET status='PENDING_TECHNICAL_EXECUTION',version=version+1 WHERE id=?", (item_id,))
            self._notify_technicians(item["application_id"], item_id)
        self.conn.commit()

    def _run_automatic(self, item_id: str, *, operation: str, correlation_id: str | None, require_verification: bool = False) -> None:
        context = self.conn.execute(
            """SELECT i.*,a.code,a.name,a.integration_key,a.provisioning_mode,r.target_employee_id,r.id request_id,
                      e.employee_number,e.corporate_username
               FROM access_request_items i JOIN applications a ON a.id=i.application_id
               JOIN access_requests r ON r.id=i.request_id JOIN employee_profiles e ON e.id=r.target_employee_id WHERE i.id=?""", (item_id,)
        ).fetchone()
        attempt = self.conn.execute("SELECT COALESCE(max(attempt_number),0)+1 FROM technical_executions WHERE item_id=? AND operation_type=?", (item_id, operation)).fetchone()[0]
        execution_id = insert(self.conn, "technical_executions", item_id=item_id, operation_type=operation, execution_mode="AUTOMATIC", status="RUNNING", started_at=utcnow(), attempt_number=attempt)
        job_id = insert(self.conn, "integration_jobs", integration_type="SIMULATED", target_system=context["integration_key"] or context["code"], operation=operation, status="RUNNING", correlation_id=correlation_id, access_request_id=context["request_id"], technical_execution_id=execution_id, scheduled_at=utcnow(), started_at=utcnow(), attempt_count=attempt, sanitized_payload_json={"employee_number": context["employee_number"], "application": context["code"]})
        self.conn.execute("UPDATE access_request_items SET status='IN_AUTOMATIC_EXECUTION',version=version+1 WHERE id=?", (item_id,))
        result = self.adapters.provisioning.execute(integration_key=context["integration_key"], operation=operation, employee=dict(context), application=dict(context))
        if result.success:
            self.conn.execute("UPDATE technical_executions SET status='SUCCEEDED',finished_at=?,outcome='SUCCESS',external_operation_id=? WHERE id=?", (utcnow(), result.external_operation_id, execution_id))
            self.conn.execute("UPDATE integration_jobs SET status='SUCCEEDED',finished_at=?,sanitized_response_json=? WHERE id=?", (utcnow(), json.dumps({"external_operation_id": result.external_operation_id}), job_id))
            if require_verification:
                self._create_manual_execution(item_id, operation="VERIFY")
                self.conn.execute("UPDATE access_request_items SET status='PENDING_TECHNICAL_EXECUTION' WHERE id=?", (item_id,))
                self._notify_technicians(context["application_id"], item_id)
            else:
                self._finish_successful_execution(item_id, execution_id, external_account_id=result.external_account_id)
        else:
            self.conn.execute("UPDATE technical_executions SET status='ERROR',finished_at=?,outcome='FAILURE',error_code=?,sanitized_error_message=?,external_operation_id=? WHERE id=?", (utcnow(), result.error_code, result.error_message, result.external_operation_id, execution_id))
            self.conn.execute("UPDATE integration_jobs SET status='FAILED',finished_at=?,error_code=?,error_description=? WHERE id=?", (utcnow(), result.error_code, result.error_message, job_id))
            self.conn.execute("UPDATE access_request_items SET status='INTEGRATION_ERROR' WHERE id=?", (item_id,))
            functional_audit(self.conn, "AUTOMATIC_EXECUTION_FAILED", "TechnicalExecution", execution_id, actor_id=None, correlation_id=correlation_id, outcome="FAILURE", reason=result.error_code)
        self.conn.commit()

    def _create_manual_execution(self, item_id: str, *, operation: str) -> str:
        existing = self.conn.execute("SELECT id FROM technical_executions WHERE item_id=? AND operation_type=? AND execution_mode='MANUAL' AND status IN ('PENDING','TAKEN')", (item_id, operation)).fetchone()
        if existing:
            return existing["id"]
        attempt = self.conn.execute("SELECT COALESCE(max(attempt_number),0)+1 FROM technical_executions WHERE item_id=? AND operation_type=?", (item_id, operation)).fetchone()[0]
        return insert(self.conn, "technical_executions", item_id=item_id, operation_type=operation, execution_mode="MANUAL", status="PENDING", attempt_number=attempt)

    def _finish_successful_execution(self, item_id: str, execution_id: str, *, executor_id: str | None = None, external_account_id: str | None = None) -> None:
        item = self.conn.execute("SELECT i.*,r.request_type,r.target_employee_id,r.id request_id,r.data_processing_id,r.data_processing_role_id,r.access_profile_id FROM access_request_items i JOIN access_requests r ON r.id=i.request_id WHERE i.id=?", (item_id,)).fetchone()
        if item["request_type"] == "REVOKE":
            rev = self.conn.execute("SELECT * FROM access_revocations WHERE revocation_item_id=?", (item_id,)).fetchone()
            self.conn.execute("UPDATE access_grants SET status='REVOKED',revoked_at=?,version=version+1 WHERE id=?", (utcnow(), rev["access_grant_id"]))
            self.conn.execute("UPDATE access_revocations SET status='COMPLETED',executed_at=?,outcome='SUCCESS',technical_execution_id=? WHERE id=?", (utcnow(), execution_id, rev["id"]))
            self.conn.execute("UPDATE access_request_items SET status='REVOKED',completed_at=?,version=version+1 WHERE id=?", (utcnow(), item_id))
            functional_audit(self.conn, "ACCESS_GRANT_REVOKED", "AccessGrant", rev["access_grant_id"], actor_id=executor_id)
        else:
            role_ids = [r["role_id"] for r in self.conn.execute("SELECT role_id FROM access_request_item_roles WHERE item_id=?", (item_id,))]
            ou_ids = [r["organization_unit_id"] for r in self.conn.execute("SELECT organization_unit_id FROM access_request_item_organization_units WHERE item_id=?", (item_id,))] or [None]
            purpose_ids = [r["purpose_id"] for r in self.conn.execute("SELECT purpose_id FROM access_request_item_purposes WHERE item_id=?", (item_id,))] or [None]
            for role_id, ou_id, purpose_id in product(role_ids, ou_ids, purpose_ids):
                try:
                    grant_id = insert(
                        self.conn, "access_grants", employee_profile_id=item["target_employee_id"], application_id=item["application_id"], role_id=role_id,
                        organization_unit_id=ou_id, purpose_id=purpose_id, originating_item_id=item_id, status="ACTIVE", activated_at=utcnow(),
                        expires_at=item["expires_at"], provisioning_mode=item["planned_execution_mode"], external_account_id=external_account_id,
                        data_processing_id=item["data_processing_id"], data_processing_role_id=item["data_processing_role_id"], access_profile_id=item["access_profile_id"],
                    )
                    functional_audit(self.conn, "ACCESS_GRANT_ACTIVATED", "AccessGrant", grant_id, actor_id=executor_id)
                except sqlite3.IntegrityError as exc:
                    if "uq_active_access_grants" not in str(exc) and "UNIQUE constraint failed" not in str(exc):
                        raise
            self.conn.execute("UPDATE access_request_items SET status='COMPLETED',completed_at=?,version=version+1 WHERE id=?", (utcnow(), item_id))
        self._aggregate_request(item["request_id"])

    def _aggregate_request(self, request_id: str) -> None:
        statuses = [r[0] for r in self.conn.execute("SELECT status FROM access_request_items WHERE request_id=?", (request_id,))]
        if not statuses:
            return
        completed = {"COMPLETED", "REVOKED"}
        if all(s in completed for s in statuses):
            status, completed_at = "COMPLETED", utcnow()
        elif all(s in completed | {"REJECTED", "CANCELLED"} for s in statuses) and any(s == "REJECTED" for s in statuses):
            status, completed_at = "REJECTED", utcnow()
        elif any(s in {"INTEGRATION_ERROR", "REVOCATION_ERROR"} for s in statuses):
            status, completed_at = "ERROR", None
        elif all(s == "DRAFT" for s in statuses):
            status, completed_at = "DRAFT", None
        else:
            status, completed_at = "IN_PROGRESS", None
        self.conn.execute("UPDATE access_requests SET status=?,completed_at=?,updated_at=CURRENT_TIMESTAMP,version=version+1 WHERE id=?", (status, completed_at, request_id))

    def _item_detail(self, item_id: str) -> dict:
        row = self.conn.execute("SELECT * FROM access_request_items WHERE id=?", (item_id,)).fetchone()
        data = dict(row)
        data["workflow_snapshot"] = json_value(data.pop("workflow_configuration_snapshot_json"), [])
        data["roles"] = [dict(r) for r in self.conn.execute("SELECT role_id,role_code_snapshot code,role_name_snapshot name FROM access_request_item_roles WHERE item_id=?", (item_id,))]
        data["organization_units"] = [dict(r) for r in self.conn.execute("SELECT organization_unit_id id,organization_unit_code_snapshot code,organization_unit_name_snapshot name FROM access_request_item_organization_units WHERE item_id=?", (item_id,))]
        data["purposes"] = [dict(r) for r in self.conn.execute("SELECT purpose_id id,purpose_code_snapshot code,purpose_name_snapshot name FROM access_request_item_purposes WHERE item_id=?", (item_id,))]
        form = self.conn.execute("SELECT * FROM application_form_submissions WHERE item_id=?", (item_id,)).fetchone()
        data["form"] = dict(form) | {"schema": json_value(form["schema_snapshot_json"], {}), "answers": json_value(form["answers_json"], {})} if form else None
        data["approvals"] = [dict(r) for r in self.conn.execute("SELECT * FROM approval_steps WHERE item_id=? ORDER BY step_order", (item_id,))]
        data["executions"] = [dict(r) for r in self.conn.execute("SELECT * FROM technical_executions WHERE item_id=? ORDER BY attempt_number", (item_id,))]
        return data

    def _can_read_request(self, user_id: str, request_id: str) -> bool:
        request = self.conn.execute("SELECT requester_user_id,target_employee_id,data_processing_id FROM access_requests WHERE id=?", (request_id,)).fetchone()
        if not request:
            return False
        authz = AuthorizationService(self.conn)
        user = self._user(user_id)
        if request["data_processing_id"] and authz.has_permission(user_id, "data-processing.approve"):
            if self.conn.execute(
                "SELECT 1 FROM data_processings WHERE id=? AND operational_owner_user_id=?", (request["data_processing_id"], user_id)
            ).fetchone():
                return True
            if self.conn.execute(
                """SELECT 1 FROM data_processing_delegates WHERE data_processing_id=? AND user_id=? AND status='ACTIVE'
                   AND valid_from<=CURRENT_TIMESTAMP AND (valid_to IS NULL OR valid_to>=CURRENT_TIMESTAMP)""",
                (request["data_processing_id"], user_id),
            ).fetchone():
                return True
        if request["target_employee_id"] == user["employee_profile_id"] and authz.has_permission(user_id, "access-request.read.self"):
            return True
        if authz.has_permission(user_id, "access-request.read.all"):
            return True
        if not authz.has_permission(user_id, "access-request.read.scoped"):
            return False
        items = self.conn.execute("SELECT id,application_id FROM access_request_items WHERE request_id=?", (request_id,)).fetchall()
        if any(authz.can(user_id, "access-request.read.scoped", {"type": "Application", "id": item["application_id"], "application_id": item["application_id"]}) for item in items):
            return True
        item_ids = [item["id"] for item in items]
        if item_ids:
            marks = ",".join("?" for _ in item_ids)
            purposes = [r[0] for r in self.conn.execute(f"SELECT purpose_id FROM access_request_item_purposes WHERE item_id IN ({marks})", item_ids)]
            if any(authz.can(user_id, "access-request.read.scoped", {"type": "DataProcessingPurpose", "id": value, "purpose_id": value}) for value in purposes):
                return True
            units = [r[0] for r in self.conn.execute(f"SELECT organization_unit_id FROM access_request_item_organization_units WHERE item_id IN ({marks})", item_ids)]
            if any(authz.can(user_id, "access-request.read.scoped", {"type": "OrganizationUnit", "id": value, "organization_unit_id": value}) for value in units):
                return True
        employee = self.conn.execute("SELECT id,manager_employee_id,primary_organization_unit_id,company FROM employee_profiles WHERE id=?", (request["target_employee_id"],)).fetchone()
        resource = {"type": "EmployeeProfile", "id": employee["id"], "employee_profile_id": employee["id"], "manager_employee_id": employee["manager_employee_id"], "organization_unit_id": employee["primary_organization_unit_id"], "company": employee["company"]}
        return authz.can(user_id, "access-request.read.scoped", resource)

    def _can_approve_processing(self, user_id: str, item_id: str) -> bool:
        authz = AuthorizationService(self.conn)
        if not authz.has_permission(user_id, "access-request.approve.processing"):
            return False
        purposes = [r[0] for r in self.conn.execute("SELECT purpose_id FROM access_request_item_purposes WHERE item_id=?", (item_id,))]
        units = [r[0] for r in self.conn.execute("SELECT organization_unit_id FROM access_request_item_organization_units WHERE item_id=?", (item_id,))]
        return any(authz.can(user_id, "access-request.approve.processing", {"type": "DataProcessingPurpose", "id": value, "purpose_id": value}) for value in purposes) or any(authz.can(user_id, "access-request.approve.processing", {"type": "OrganizationUnit", "id": value, "organization_unit_id": value}) for value in units)

    def _can_read_grant(self, user_id: str, grant) -> bool:
        authz = AuthorizationService(self.conn)
        user = self._user(user_id)
        if grant["employee_profile_id"] == user["employee_profile_id"] and authz.has_permission(user_id, "access-grant.read.self"):
            return True
        if authz.has_permission(user_id, "access-grant.read.all"):
            return True
        if authz.can(user_id, "access-grant.read.scoped", {"type": "Application", "id": grant["application_id"], "application_id": grant["application_id"]}):
            return True
        employee_resource = {
            "type": "EmployeeProfile", "id": grant["employee_profile_id"], "employee_profile_id": grant["employee_profile_id"],
            "manager_employee_id": grant.get("manager_employee_id") if isinstance(grant, dict) else grant["manager_employee_id"],
            "organization_unit_id": grant.get("primary_organization_unit_id") if isinstance(grant, dict) else grant["primary_organization_unit_id"],
            "company": grant.get("company") if isinstance(grant, dict) else grant["company"],
        }
        return authz.can(user_id, "access-grant.read.scoped", employee_resource)

    def _notify(self, user_id: str | None, notification_type: str, subject: str, payload: dict) -> None:
        if user_id:
            self.adapters.notifications.send(self.conn, recipient_user_id=user_id, notification_type=notification_type, subject=subject, payload=payload)

    def _notify_approvers(self, application_id: str, approval_type: str, item_id: str, step_id: str) -> None:
        role = "DATA_PROCESSING_MANAGER" if approval_type == "DATA_PROCESSING_APPROVAL" else "APPLICATION_MANAGER"
        rows = self.conn.execute("""SELECT DISTINCT ura.user_id FROM user_role_assignments ura JOIN system_roles sr ON sr.id=ura.role_id
                                    WHERE sr.code=? AND ura.status='ACTIVE'""", (role,)).fetchall()
        for row in rows:
            authz = AuthorizationService(self.conn)
            permission = "access-request.approve.processing" if role == "DATA_PROCESSING_MANAGER" else "access-request.approve.application"
            if (role == "DATA_PROCESSING_MANAGER" and self._can_approve_processing(row["user_id"], item_id)) or authz.can(row["user_id"], permission, {"type": "Application", "id": application_id, "application_id": application_id}):
                self._notify(row["user_id"], "APPROVAL_REQUIRED", "Richiesta da validare", {"item_id": item_id, "step_id": step_id})

    def _notify_technicians(self, application_id: str, item_id: str) -> None:
        rows = self.conn.execute("""SELECT DISTINCT ura.user_id FROM user_role_assignments ura JOIN system_roles sr ON sr.id=ura.role_id
                                    WHERE sr.code='APPLICATION_TECHNICIAN' AND ura.status='ACTIVE'""").fetchall()
        for row in rows:
            if AuthorizationService(self.conn).can(row["user_id"], "technical-execution.read", {"type": "Application", "id": application_id, "application_id": application_id}):
                self._notify(row["user_id"], "TECHNICAL_EXECUTION_REQUIRED", "Intervento tecnico richiesto", {"item_id": item_id})

    def _request(self, request_id: str):
        row = self.conn.execute("SELECT * FROM access_requests WHERE id=?", (request_id,)).fetchone()
        if not row:
            raise NotFoundError("Richiesta non trovata.")
        return row

    def _user(self, user_id: str):
        row = self.conn.execute("SELECT * FROM users WHERE id=? AND account_status='ACTIVE'", (user_id,)).fetchone()
        if not row:
            raise ForbiddenError("Utente non attivo.")
        return row

    def _execution(self, execution_id: str):
        row = self.conn.execute("""SELECT te.*,i.application_id,i.request_id FROM technical_executions te
                                   JOIN access_request_items i ON i.id=te.item_id WHERE te.id=?""", (execution_id,)).fetchone()
        if not row:
            raise NotFoundError("Esecuzione tecnica non trovata.")
        return row

    def _next_request_number(self) -> str:
        year = datetime.now(UTC).year
        count = self.conn.execute("SELECT count(*) FROM access_requests WHERE request_number LIKE ?", (f"GRH-{year}-%",)).fetchone()[0]
        for sequence in range(count + 1, count + 1000):
            number = f"GRH-{year}-{sequence:05d}"
            if not self.conn.execute("SELECT 1 FROM access_requests WHERE request_number=?", (number,)).fetchone():
                return number
        raise ConflictError("Impossibile generare il numero richiesta.")

    def _system_user_id(self) -> str:
        row = self.conn.execute("""SELECT u.id FROM users u JOIN user_role_assignments ura ON ura.user_id=u.id
                                    JOIN system_roles sr ON sr.id=ura.role_id WHERE sr.code='SYSTEM' LIMIT 1""").fetchone()
        if row:
            return row["id"]
        row = self.conn.execute("SELECT id FROM users WHERE account_status='ACTIVE' ORDER BY created_at LIMIT 1").fetchone()
        if not row:
            raise ValidationError("Nessun utente di sistema disponibile.")
        return row["id"]
