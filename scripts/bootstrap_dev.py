from __future__ import annotations

import argparse
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from granthub.db import connect, migrate
from seeds.dev_seed import load


def main() -> None:
    parser = argparse.ArgumentParser(description="Crea il database dimostrativo GrantHub con dati sintetici.")
    parser.add_argument("--database", default="granthub_dev.sqlite3")
    parser.add_argument("--reset", action="store_true", help="Ricrea il solo database indicato se esiste.")
    args = parser.parse_args()
    database = Path(args.database).resolve()
    if args.reset and database.exists():
        database.unlink()
    conn = connect(str(database))
    migrate(conn)
    if conn.execute("SELECT count(*) FROM users").fetchone()[0]:
        print(f"Database già popolato: {database}")
        conn.close()
        return
    load(conn)
    conn.close()
    print(f"Database sintetico pronto: {database}")


if __name__ == "__main__":
    main()
