-- Authentication, identity linking, RBAC and ABAC foundation.
ALTER TABLE users ADD COLUMN external_issuer TEXT;
ALTER TABLE users ADD COLUMN external_subject TEXT;
ALTER TABLE users ADD COLUMN display_name TEXT;
ALTER TABLE users ADD COLUMN last_login_at TEXT;
ALTER TABLE users ADD COLUMN is_interactive_login_allowed INTEGER NOT NULL DEFAULT 1;
CREATE UNIQUE INDEX uq_users_external_identity ON users(external_issuer, external_subject) WHERE external_issuer IS NOT NULL AND external_subject IS NOT NULL;
CREATE INDEX ix_users_employee_profile ON users(employee_profile_id);

CREATE TABLE system_roles(id TEXT PRIMARY KEY, code TEXT NOT NULL UNIQUE, name TEXT NOT NULL, description TEXT, is_system_role INTEGER NOT NULL DEFAULT 0, is_active INTEGER NOT NULL DEFAULT 1, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE permissions(id TEXT PRIMARY KEY, code TEXT NOT NULL UNIQUE, description TEXT NOT NULL, category TEXT NOT NULL, is_active INTEGER NOT NULL DEFAULT 1);
CREATE TABLE role_permissions(id TEXT PRIMARY KEY, role_id TEXT NOT NULL, permission_id TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, FOREIGN KEY(role_id) REFERENCES system_roles(id) ON DELETE RESTRICT, FOREIGN KEY(permission_id) REFERENCES permissions(id) ON DELETE RESTRICT, UNIQUE(role_id, permission_id));
CREATE TABLE user_role_assignments(id TEXT PRIMARY KEY, user_id TEXT NOT NULL, role_id TEXT NOT NULL, valid_from TEXT NOT NULL, valid_to TEXT, status TEXT NOT NULL CHECK(status IN ('ACTIVE','REVOKED','SUSPENDED')), assigned_by_user_id TEXT, assignment_reason TEXT, assigned_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, revoked_at TEXT, FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE RESTRICT, FOREIGN KEY(role_id) REFERENCES system_roles(id) ON DELETE RESTRICT, FOREIGN KEY(assigned_by_user_id) REFERENCES users(id) ON DELETE SET NULL, CHECK(valid_to IS NULL OR valid_to >= valid_from));
CREATE INDEX ix_user_role_assignments_user ON user_role_assignments(user_id);
CREATE TABLE authorization_scopes(id TEXT PRIMARY KEY, role_assignment_id TEXT NOT NULL, scope_type TEXT NOT NULL CHECK(scope_type IN ('GLOBAL','COMPANY','ORGANIZATION_UNIT','APPLICATION','DATA_PROCESSING_PURPOSE','EMPLOYEE','SUBORDINATES','SELF')), entity_id TEXT, include_descendants INTEGER NOT NULL DEFAULT 0, valid_from TEXT NOT NULL, valid_to TEXT, status TEXT NOT NULL CHECK(status IN ('ACTIVE','REVOKED','SUSPENDED')), created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, FOREIGN KEY(role_assignment_id) REFERENCES user_role_assignments(id) ON DELETE RESTRICT, CHECK(valid_to IS NULL OR valid_to >= valid_from));
CREATE INDEX ix_authorization_scopes_assignment ON authorization_scopes(role_assignment_id);
