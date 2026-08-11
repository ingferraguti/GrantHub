from __future__ import annotations
import sqlite3
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MIGRATIONS = ROOT / "migrations"

def connect(path: str = ":memory:") -> sqlite3.Connection:
    # FastAPI may create and consume synchronous dependencies on different
    # worker threads during the same request. Connections remain request-local,
    # but must be allowed to move between those workers.
    conn = sqlite3.connect(path, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA busy_timeout = 5000")
    return conn

def migrate(conn: sqlite3.Connection) -> None:
    conn.execute("CREATE TABLE IF NOT EXISTS schema_migrations(version TEXT PRIMARY KEY, applied_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)")
    applied = {r[0] for r in conn.execute("SELECT version FROM schema_migrations")}
    for file in sorted(MIGRATIONS.glob("*.sql")):
        if file.name in applied: continue
        conn.executescript(file.read_text())
        conn.execute("INSERT INTO schema_migrations(version) VALUES (?)", (file.name,))
    conn.commit()
