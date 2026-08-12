-- Optional data-processing bundles. These are operational authorization
-- objects and are intentionally distinct from a GDPR Article 30 register.
CREATE TABLE data_processings(
  id TEXT PRIMARY KEY,
  code TEXT NOT NULL UNIQUE,
  name TEXT NOT NULL,
  description TEXT NOT NULL,
  operational_owner_user_id TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'ACTIVE' CHECK(status IN ('ACTIVE','INACTIVE','RETIRED')),
  configuration_version INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY(operational_owner_user_id) REFERENCES users(id) ON DELETE RESTRICT
);

CREATE TABLE data_processing_delegates(
  id TEXT PRIMARY KEY,
  data_processing_id TEXT NOT NULL,
  user_id TEXT NOT NULL,
  delegation_note TEXT,
  valid_from TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  valid_to TEXT,
  status TEXT NOT NULL DEFAULT 'ACTIVE' CHECK(status IN ('ACTIVE','REVOKED')),
  FOREIGN KEY(data_processing_id) REFERENCES data_processings(id) ON DELETE RESTRICT,
  FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE RESTRICT,
  UNIQUE(data_processing_id,user_id),
  CHECK(valid_to IS NULL OR valid_to >= valid_from)
);

CREATE TABLE data_processing_applications(
  id TEXT PRIMARY KEY,
  data_processing_id TEXT NOT NULL,
  application_id TEXT NOT NULL,
  display_order INTEGER NOT NULL DEFAULT 0,
  FOREIGN KEY(data_processing_id) REFERENCES data_processings(id) ON DELETE RESTRICT,
  FOREIGN KEY(application_id) REFERENCES applications(id) ON DELETE RESTRICT,
  UNIQUE(data_processing_id,application_id)
);

CREATE TABLE data_processing_roles(
  id TEXT PRIMARY KEY,
  data_processing_id TEXT NOT NULL,
  code TEXT NOT NULL,
  name TEXT NOT NULL,
  description TEXT,
  configuration_version INTEGER NOT NULL DEFAULT 1,
  is_active INTEGER NOT NULL DEFAULT 1,
  FOREIGN KEY(data_processing_id) REFERENCES data_processings(id) ON DELETE RESTRICT,
  UNIQUE(data_processing_id,code)
);

CREATE TABLE data_processing_role_application_roles(
  id TEXT PRIMARY KEY,
  data_processing_role_id TEXT NOT NULL,
  application_id TEXT NOT NULL,
  application_role_id TEXT NOT NULL,
  FOREIGN KEY(data_processing_role_id) REFERENCES data_processing_roles(id) ON DELETE RESTRICT,
  FOREIGN KEY(application_id) REFERENCES applications(id) ON DELETE RESTRICT,
  FOREIGN KEY(application_role_id) REFERENCES application_roles(id) ON DELETE RESTRICT,
  UNIQUE(data_processing_role_id,application_id,application_role_id)
);

ALTER TABLE access_requests ADD COLUMN data_processing_id TEXT REFERENCES data_processings(id) ON DELETE RESTRICT;
ALTER TABLE access_requests ADD COLUMN data_processing_role_id TEXT REFERENCES data_processing_roles(id) ON DELETE RESTRICT;
ALTER TABLE access_requests ADD COLUMN data_processing_snapshot_json TEXT CHECK(data_processing_snapshot_json IS NULL OR json_valid(data_processing_snapshot_json));

CREATE TABLE data_processing_approval_steps(
  id TEXT PRIMARY KEY,
  request_id TEXT NOT NULL UNIQUE,
  data_processing_id TEXT NOT NULL,
  data_processing_role_id TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'PENDING' CHECK(status IN ('PENDING','APPROVED','REJECTED','RETURNED_FOR_CHANGES','CANCELLED')),
  expected_approver_user_id TEXT,
  actual_approver_user_id TEXT,
  assigned_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  decided_at TEXT,
  outcome TEXT,
  note TEXT,
  version INTEGER NOT NULL DEFAULT 1,
  configuration_version INTEGER NOT NULL,
  FOREIGN KEY(request_id) REFERENCES access_requests(id) ON DELETE RESTRICT,
  FOREIGN KEY(data_processing_id) REFERENCES data_processings(id) ON DELETE RESTRICT,
  FOREIGN KEY(data_processing_role_id) REFERENCES data_processing_roles(id) ON DELETE RESTRICT,
  FOREIGN KEY(expected_approver_user_id) REFERENCES users(id) ON DELETE SET NULL,
  FOREIGN KEY(actual_approver_user_id) REFERENCES users(id) ON DELETE SET NULL
);

ALTER TABLE access_grants ADD COLUMN data_processing_id TEXT REFERENCES data_processings(id) ON DELETE RESTRICT;
ALTER TABLE access_grants ADD COLUMN data_processing_role_id TEXT REFERENCES data_processing_roles(id) ON DELETE RESTRICT;

CREATE INDEX ix_data_processing_applications_processing ON data_processing_applications(data_processing_id,display_order);
CREATE INDEX ix_data_processing_delegates_processing ON data_processing_delegates(data_processing_id,status);
CREATE INDEX ix_data_processing_roles_processing ON data_processing_roles(data_processing_id,is_active);
CREATE INDEX ix_processing_approval_status ON data_processing_approval_steps(status,assigned_at);
CREATE INDEX ix_requests_data_processing ON access_requests(data_processing_id,status);
