from __future__ import annotations
import json, sqlite3, uuid
from typing import Any

def new_uuid() -> str: return str(uuid.uuid4())

def insert(conn: sqlite3.Connection, table: str, **values: Any) -> str:
    values.setdefault("id", new_uuid())
    cols = ", ".join(values)
    marks = ", ".join(["?"] * len(values))
    conn.execute(f"INSERT INTO {table} ({cols}) VALUES ({marks})", tuple(_v(v) for v in values.values()))
    return values["id"]

def _v(v: Any) -> Any:
    return json.dumps(v, sort_keys=True) if isinstance(v, (dict, list)) else v

def add_request_item_role(conn: sqlite3.Connection, item_id: str, role_id: str) -> str:
    row = conn.execute("""
      SELECT i.application_id, r.application_id role_app, r.code, r.name, r.configuration_version
      FROM access_request_items i JOIN application_roles r ON r.id=? WHERE i.id=?
    """, (role_id, item_id)).fetchone()
    if not row: raise ValueError("item or role not found")
    if row["application_id"] != row["role_app"]: raise ValueError("role does not belong to item application")
    return insert(conn, "access_request_item_roles", item_id=item_id, role_id=role_id,
                  role_code_snapshot=row["code"], role_name_snapshot=row["name"], role_configuration_version=row["configuration_version"])

def submit_request(conn: sqlite3.Connection, request_id: str) -> None:
    count = conn.execute("SELECT count(*) FROM access_request_items WHERE request_id=?", (request_id,)).fetchone()[0]
    if count < 1: raise ValueError("submitted request must contain at least one item")
    conn.execute("UPDATE access_requests SET status='SUBMITTED', submitted_at=CURRENT_TIMESTAMP, updated_at=CURRENT_TIMESTAMP WHERE id=?", (request_id,))

def update_audit_log(conn: sqlite3.Connection, audit_id: str, **changes: Any) -> None:
    raise PermissionError("audit log is append-only through the application repository")

def seed_security_catalog(conn: sqlite3.Connection) -> None:
    roles={
      'REQUESTER':['profile.read.self','employee.search','application.read','access-profile.read','data-processing.read','access-request.create.self','access-request.read.self','access-request.update.draft','access-request.cancel','notification.read.self','access-grant.read.self'],
      'REQUESTER_FOR_OTHERS':['access-request.create.others','access-request.read.scoped'],
      'LINE_MANAGER':['profile.read.subordinates','employee.search','application.read','access-profile.read','data-processing.read','access-request.read.scoped','access-request.create.others','access-grant.read.scoped','access-revocation.create'],
      'DATA_PROCESSING_MANAGER':['application.read','access-profile.read','data-processing.read','data-processing.approve','processing-register.read','processing-register.configure','access-request.read.scoped','access-request.approve.processing','notification.read.self'],
      'APPLICATION_MANAGER':['application.read','access-profile.read','data-processing.read','data-processing.approve','access-request.read.scoped','access-request.approve.application','access-grant.read.scoped','access-revocation.create','notification.read.self'],
      'APPLICATION_TECHNICIAN':['application.read','technical-execution.read','technical-execution.assign.self','technical-execution.complete','access-request.read.scoped','access-grant.read.scoped','access-revocation.execute','notification.read.self'],
      'FUNCTIONAL_ADMIN':['application.read','application.configure','access-profile.read','access-profile.configure','data-processing.read','data-processing.configure','processing-register.read','processing-register.configure','processing-register.export','application-role.configure','workflow.configure','employee.search','access-request.read.all','access-grant.read.all','access-revocation.create','job.execute','report.read'],
      'TECHNICAL_ADMIN':['application.read','integration.configure','integration-job.read','system.administration','technical-execution.read','job.execute','report.read'],
      'AUDITOR':['audit.read','audit.export','processing-register.read','processing-register.export'],
      'SECURITY_ADMIN':['user-role.manage','audit.read'],
      'SYSTEM':['system.administration','job.execute','technical-execution.complete','access-revocation.execute'],
    }
    cats={p:p.split('.')[0] for ps in roles.values() for p in ps}
    for code,cat in cats.items():
        conn.execute('INSERT OR IGNORE INTO permissions(id,code,description,category,is_active) VALUES (?,?,?,?,1)',(new_uuid(),code,code,cat))
    for code,perms in roles.items():
        conn.execute('INSERT OR IGNORE INTO system_roles(id,code,name,description,is_system_role,is_active) VALUES (?,?,?,?,?,1)',(new_uuid(),code,code.replace('_',' ').title(),f'GrantHub role {code}',1 if code=='SYSTEM' else 0))
        role_id=conn.execute('select id from system_roles where code=?',(code,)).fetchone()[0]
        for perm in perms:
            pid=conn.execute('select id from permissions where code=?',(perm,)).fetchone()[0]
            conn.execute('INSERT OR IGNORE INTO role_permissions(id,role_id,permission_id) VALUES (?,?,?)',(new_uuid(),role_id,pid))
    conn.commit()

def assign_role(conn: sqlite3.Connection, user_id: str, role_code: str, *, assigned_by_user_id: str|None=None, reason: str='synthetic', valid_from: str='2026-01-01', valid_to: str|None=None) -> str:
    role=conn.execute('select id from system_roles where code=?',(role_code,)).fetchone()
    if not role: raise ValueError('role not found')
    return insert(conn,'user_role_assignments',user_id=user_id,role_id=role['id'],valid_from=valid_from,valid_to=valid_to,status='ACTIVE',assigned_by_user_id=assigned_by_user_id,assignment_reason=reason)

def add_scope(conn: sqlite3.Connection, assignment_id: str, scope_type: str, *, entity_id: str|None=None, include_descendants: bool=False, valid_from: str='2026-01-01', valid_to: str|None=None) -> str:
    role=conn.execute('select sr.code from user_role_assignments ura join system_roles sr on sr.id=ura.role_id where ura.id=?',(assignment_id,)).fetchone()
    if scope_type=='GLOBAL' and (not role or role['code'] not in {'FUNCTIONAL_ADMIN','TECHNICAL_ADMIN','AUDITOR','SECURITY_ADMIN','SYSTEM'}):
        raise PermissionError('GLOBAL scope is limited to administrative roles')
    return insert(conn,'authorization_scopes',role_assignment_id=assignment_id,scope_type=scope_type,entity_id=entity_id,include_descendants=1 if include_descendants else 0,valid_from=valid_from,valid_to=valid_to,status='ACTIVE')
