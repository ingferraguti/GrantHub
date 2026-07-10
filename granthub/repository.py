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
