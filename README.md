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

## Authentication and authorization foundation

GrantHub separates the external authenticated identity from the internal `users` account, the linked `employee_profiles` record, GrantHub `system_roles`, atomic `permissions`, and ABAC `authorization_scopes`.

Configuration is provided through environment variables; copy `.env.example` and inject real secrets only through your runtime or secret manager. Key settings include:

* `GRANTHUB_OIDC_ISSUER`, `GRANTHUB_OIDC_AUDIENCE`, `GRANTHUB_OIDC_CLIENT_ID`
* `GRANTHUB_OIDC_REDIRECT_URI`, `GRANTHUB_OIDC_LOGOUT_URI`, `GRANTHUB_OIDC_SCOPE`
* `GRANTHUB_OIDC_USERNAME_CLAIM`, `GRANTHUB_OIDC_EMAIL_CLAIM`, `GRANTHUB_OIDC_EMPLOYEE_ID_CLAIM`
* `GRANTHUB_CLOCK_SKEW_SECONDS`, `GRANTHUB_SESSION_DURATION_SECONDS`
* `GRANTHUB_ALLOW_AUTO_PROVISION`, `GRANTHUB_ALLOW_LIMITED_ACCOUNT_WITHOUT_PROFILE`
* `GRANTHUB_LOCAL_AUTH_ENABLED=false` by default; do not enable in production.

The intended enterprise Identity Provider integration is provider-neutral OpenID Connect Authorization Code Flow with PKCE. The current Python foundation validates signed synthetic HS256 JWTs in tests and keeps provider-specific callback/session controllers for a later web increment.

Apply all migrations:

```bash
python - <<'PY'
from granthub.db import connect, migrate
conn = connect('granthub_dev.sqlite3')
migrate(conn)
print('Database migrated: granthub_dev.sqlite3')
PY
```

Load development-only seed data, including the security catalog and synthetic scoped users:

```bash
python seeds/dev_seed.py granthub_dev.sqlite3
```

Run tests:

```bash
pytest -q
```

Architecture details are documented in `docs/architecture/authentication-authorization.md`.
