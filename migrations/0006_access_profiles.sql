-- GrantHub-owned application groups and access profiles. Conformia links to
-- profiles without owning their application-role mappings.
CREATE TABLE application_groups(
  id TEXT PRIMARY KEY,
  code TEXT NOT NULL UNIQUE,
  name TEXT NOT NULL,
  description TEXT,
  owner_user_id TEXT,
  status TEXT NOT NULL DEFAULT 'ACTIVE' CHECK(status IN ('ACTIVE','INACTIVE','RETIRED')),
  configuration_version INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY(owner_user_id) REFERENCES users(id) ON DELETE SET NULL
);

CREATE TABLE application_group_members(
  id TEXT PRIMARY KEY,
  application_group_id TEXT NOT NULL,
  application_id TEXT NOT NULL,
  display_order INTEGER NOT NULL DEFAULT 0,
  FOREIGN KEY(application_group_id) REFERENCES application_groups(id) ON DELETE RESTRICT,
  FOREIGN KEY(application_id) REFERENCES applications(id) ON DELETE RESTRICT,
  UNIQUE(application_group_id,application_id)
);

CREATE TABLE access_profiles(
  id TEXT PRIMARY KEY,
  application_group_id TEXT NOT NULL,
  code TEXT NOT NULL,
  name TEXT NOT NULL,
  description TEXT,
  status TEXT NOT NULL DEFAULT 'ACTIVE' CHECK(status IN ('ACTIVE','INACTIVE','RETIRED')),
  configuration_version INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY(application_group_id) REFERENCES application_groups(id) ON DELETE RESTRICT,
  UNIQUE(application_group_id,code)
);

CREATE TABLE access_profile_application_roles(
  id TEXT PRIMARY KEY,
  access_profile_id TEXT NOT NULL,
  application_id TEXT NOT NULL,
  application_role_id TEXT NOT NULL,
  FOREIGN KEY(access_profile_id) REFERENCES access_profiles(id) ON DELETE RESTRICT,
  FOREIGN KEY(application_id) REFERENCES applications(id) ON DELETE RESTRICT,
  FOREIGN KEY(application_role_id) REFERENCES application_roles(id) ON DELETE RESTRICT,
  UNIQUE(access_profile_id,application_id,application_role_id)
);

CREATE TABLE data_processing_access_profiles(
  id TEXT PRIMARY KEY,
  data_processing_id TEXT NOT NULL,
  access_profile_id TEXT NOT NULL,
  display_order INTEGER NOT NULL DEFAULT 0,
  FOREIGN KEY(data_processing_id) REFERENCES data_processings(id) ON DELETE RESTRICT,
  FOREIGN KEY(access_profile_id) REFERENCES access_profiles(id) ON DELETE RESTRICT,
  UNIQUE(data_processing_id,access_profile_id)
);

ALTER TABLE access_requests ADD COLUMN access_profile_id TEXT REFERENCES access_profiles(id) ON DELETE RESTRICT;
ALTER TABLE access_requests ADD COLUMN access_profile_snapshot_json TEXT CHECK(access_profile_snapshot_json IS NULL OR json_valid(access_profile_snapshot_json));
ALTER TABLE access_grants ADD COLUMN access_profile_id TEXT REFERENCES access_profiles(id) ON DELETE RESTRICT;

-- Allow new processing approvals to reference a GrantHub profile. The legacy
-- processing-role reference remains nullable for historical rows.
DROP INDEX ix_processing_approval_status;
ALTER TABLE data_processing_approval_steps RENAME TO data_processing_approval_steps_legacy;
CREATE TABLE data_processing_approval_steps(
  id TEXT PRIMARY KEY,
  request_id TEXT NOT NULL UNIQUE,
  data_processing_id TEXT NOT NULL,
  data_processing_role_id TEXT,
  access_profile_id TEXT,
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
  FOREIGN KEY(access_profile_id) REFERENCES access_profiles(id) ON DELETE RESTRICT,
  FOREIGN KEY(expected_approver_user_id) REFERENCES users(id) ON DELETE SET NULL,
  FOREIGN KEY(actual_approver_user_id) REFERENCES users(id) ON DELETE SET NULL,
  CHECK(data_processing_role_id IS NOT NULL OR access_profile_id IS NOT NULL)
);
INSERT INTO data_processing_approval_steps(
  id,request_id,data_processing_id,data_processing_role_id,status,
  expected_approver_user_id,actual_approver_user_id,assigned_at,decided_at,
  outcome,note,version,configuration_version
)
SELECT id,request_id,data_processing_id,data_processing_role_id,status,
  expected_approver_user_id,actual_approver_user_id,assigned_at,decided_at,
  outcome,note,version,configuration_version
FROM data_processing_approval_steps_legacy;
DROP TABLE data_processing_approval_steps_legacy;
CREATE INDEX ix_processing_approval_status ON data_processing_approval_steps(status,assigned_at);

CREATE INDEX ix_application_group_members_group ON application_group_members(application_group_id,display_order);
CREATE INDEX ix_access_profiles_group ON access_profiles(application_group_id,status);
CREATE INDEX ix_access_profile_roles_profile ON access_profile_application_roles(access_profile_id,application_id);
CREATE INDEX ix_processing_profiles_processing ON data_processing_access_profiles(data_processing_id,display_order);
CREATE INDEX ix_requests_access_profile ON access_requests(access_profile_id,status);

-- Backfill installations that already contain the former processing bundles.
INSERT INTO application_groups(id,code,name,description,owner_user_id,status,configuration_version,created_at,updated_at)
SELECT 'legacy-group-' || id,'LEGACY_' || code,name,description,operational_owner_user_id,status,configuration_version,created_at,updated_at
FROM data_processings;
INSERT INTO application_group_members(id,application_group_id,application_id,display_order)
SELECT 'legacy-member-' || id,'legacy-group-' || data_processing_id,application_id,display_order
FROM data_processing_applications;
INSERT INTO access_profiles(id,application_group_id,code,name,description,status,configuration_version)
SELECT 'legacy-profile-' || id,'legacy-group-' || data_processing_id,code,name,description,
       CASE WHEN is_active=1 THEN 'ACTIVE' ELSE 'INACTIVE' END,configuration_version
FROM data_processing_roles;
INSERT INTO access_profile_application_roles(id,access_profile_id,application_id,application_role_id)
SELECT 'legacy-profile-map-' || id,'legacy-profile-' || data_processing_role_id,application_id,application_role_id
FROM data_processing_role_application_roles;
INSERT INTO data_processing_access_profiles(id,data_processing_id,access_profile_id,display_order)
SELECT 'legacy-processing-profile-' || id,data_processing_id,'legacy-profile-' || id,0
FROM data_processing_roles;
UPDATE access_requests SET access_profile_id='legacy-profile-' || data_processing_role_id
WHERE data_processing_role_id IS NOT NULL;
UPDATE access_grants SET access_profile_id='legacy-profile-' || data_processing_role_id
WHERE data_processing_role_id IS NOT NULL;
