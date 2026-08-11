from __future__ import annotations

import hashlib
import mimetypes
import re
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Protocol

from granthub.repository import insert


@dataclass(frozen=True)
class ProvisioningResult:
    success: bool
    external_operation_id: str
    external_account_id: str | None = None
    error_code: str | None = None
    error_message: str | None = None


class DirectoryAdapter(Protocol):
    def search(self, conn, query: str = "", *, limit: int = 25) -> list[dict]: ...


class ProvisioningAdapter(Protocol):
    def execute(self, *, integration_key: str | None, operation: str, employee: dict, application: dict) -> ProvisioningResult: ...


class SignatureAdapter(Protocol):
    def sign(self, *, user_id: str, document_hash: str) -> dict: ...


class NotificationAdapter(Protocol):
    def send(self, conn, *, recipient_user_id: str, notification_type: str, subject: str, payload: dict) -> str: ...


class AttachmentStorage(Protocol):
    def store(self, *, content: bytes, filename: str, content_type: str | None = None) -> dict: ...


class SyntheticDirectoryAdapter:
    """Read-only view of synthetic employee directory data."""

    def search(self, conn, query: str = "", *, limit: int = 25) -> list[dict]:
        term = f"%{query.strip()}%"
        rows = conn.execute(
            """
            SELECT e.id, e.employee_number, e.first_name, e.last_name,
                   e.corporate_username, e.corporate_email, e.company, e.site,
                   e.responsibility_center, e.primary_organization_unit_id,
                   e.manager_employee_id, e.relationship_status, e.relationship_end_date,
                   ou.name organization_unit_name
            FROM employee_profiles e
            LEFT JOIN organization_units ou ON ou.id=e.primary_organization_unit_id
            WHERE (?='' OR e.first_name LIKE ? OR e.last_name LIKE ?
                   OR e.employee_number LIKE ? OR e.corporate_username LIKE ?)
            ORDER BY e.last_name, e.first_name LIMIT ?
            """,
            (query.strip(), term, term, term, term, limit),
        ).fetchall()
        return [dict(row) for row in rows]


class SimulatedProvisioningAdapter:
    """Deterministic adapter: keys containing FAIL fail; FLAKY fails once per operation."""

    def __init__(self) -> None:
        self._attempts: dict[str, int] = {}

    def execute(self, *, integration_key: str | None, operation: str, employee: dict, application: dict) -> ProvisioningResult:
        key = (integration_key or application.get("code") or "MANUAL").upper()
        operation_key = f"{key}:{operation}:{employee.get('id')}"
        self._attempts[operation_key] = self._attempts.get(operation_key, 0) + 1
        external_id = f"sim-{uuid.uuid4().hex[:12]}"
        if "FAIL" in key or ("FLAKY" in key and self._attempts[operation_key] == 1):
            return ProvisioningResult(
                success=False,
                external_operation_id=external_id,
                error_code="SIMULATED_FAILURE",
                error_message="Errore simulato del sistema esterno.",
            )
        return ProvisioningResult(
            success=True,
            external_operation_id=external_id,
            external_account_id=f"{application.get('code','app').lower()}-{employee.get('employee_number','user').lower()}",
        )


class SimulatedSignatureAdapter:
    def sign(self, *, user_id: str, document_hash: str) -> dict:
        return {
            "provider": "SIMULATED",
            "external_transaction_id": f"sig-{uuid.uuid4().hex[:12]}",
            "status": "SIGNED",
            "document_hash": document_hash,
            "hash_algorithm": "SHA-256",
        }


class DatabaseNotificationAdapter:
    def send(self, conn, *, recipient_user_id: str, notification_type: str, subject: str, payload: dict) -> str:
        timestamp = datetime.now(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")
        return insert(
            conn,
            "notifications",
            recipient_user_id=recipient_user_id,
            channel="IN_APP",
            notification_type=notification_type,
            subject=subject,
            template_key=notification_type.lower(),
            payload_json=payload,
            status="DELIVERED",
            scheduled_at=timestamp,
            sent_at=timestamp,
        )


class LocalAttachmentStorageAdapter:
    def __init__(self, root: str | Path = ".granthub-attachments", *, max_size: int = 5 * 1024 * 1024) -> None:
        self.root = Path(root).resolve()
        self.max_size = max_size

    def store(self, *, content: bytes, filename: str, content_type: str | None = None) -> dict:
        if not content:
            raise ValueError("L'allegato è vuoto.")
        if len(content) > self.max_size:
            raise ValueError("L'allegato supera il limite di 5 MB.")
        safe_name = re.sub(r"[^A-Za-z0-9._-]", "_", Path(filename).name)[:120] or "attachment.bin"
        detected = content_type or mimetypes.guess_type(safe_name)[0] or "application/octet-stream"
        if detected in {"application/x-msdownload", "application/x-sh", "application/x-bat"}:
            raise ValueError("Tipo di allegato non consentito.")
        digest = hashlib.sha256(content).hexdigest()
        storage_key = f"{digest[:2]}/{uuid.uuid4().hex}-{safe_name}"
        target = (self.root / storage_key).resolve()
        if self.root not in target.parents:
            raise ValueError("Nome allegato non valido.")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(content)
        return {
            "storage_key": storage_key,
            "safe_name": safe_name,
            "size_bytes": len(content),
            "content_hash": digest,
            "detected_mime_type": detected,
            "antivirus_scan_status": "SIMULATED_CLEAN",
        }
