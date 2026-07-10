# GrantHub
GrantHub is a centralized access governance platform for managing application access requests, approvals, provisioning, revocations, and audit trails across the entire access lifecycle.

## Development database

GrantHub currently uses a minimal Python 3.12 + SQLite foundation for the first domain-model increment.

Create an empty development database and apply migrations:

```bash
python - <<'PY'
from granthub.db import connect, migrate
conn = connect('granthub_dev.sqlite3')
migrate(conn)
print('Database migrated: granthub_dev.sqlite3')
PY
```

Load synthetic development data, never intended for production:

```bash
python seeds/dev_seed.py granthub_dev.sqlite3
```

Run tests:

```bash
pytest -q
```
