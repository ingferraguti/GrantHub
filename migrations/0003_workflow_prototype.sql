-- Configurable workflow templates and immutable request-item snapshots.
CREATE TABLE workflow_templates(
  id TEXT PRIMARY KEY,
  code TEXT NOT NULL,
  name TEXT NOT NULL,
  description TEXT,
  configuration_version INTEGER NOT NULL DEFAULT 1,
  status TEXT NOT NULL CHECK(status IN ('DRAFT','PUBLISHED','RETIRED')),
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  published_at TEXT,
  UNIQUE(code, configuration_version)
);

CREATE TABLE workflow_step_definitions(
  id TEXT PRIMARY KEY,
  workflow_template_id TEXT NOT NULL,
  step_type TEXT NOT NULL CHECK(step_type IN ('DATA_PROCESSING_APPROVAL','APPLICATION_APPROVAL','DIGITAL_SIGNATURE','TECHNICAL_EXECUTION')),
  step_order INTEGER NOT NULL,
  approver_rule TEXT,
  is_required INTEGER NOT NULL DEFAULT 1,
  configuration_json TEXT NOT NULL DEFAULT '{}' CHECK(json_valid(configuration_json)),
  FOREIGN KEY(workflow_template_id) REFERENCES workflow_templates(id) ON DELETE RESTRICT,
  UNIQUE(workflow_template_id, step_order)
);

CREATE TABLE application_workflows(
  id TEXT PRIMARY KEY,
  application_id TEXT NOT NULL,
  workflow_template_id TEXT NOT NULL,
  is_active INTEGER NOT NULL DEFAULT 1,
  valid_from TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  valid_to TEXT,
  FOREIGN KEY(application_id) REFERENCES applications(id) ON DELETE RESTRICT,
  FOREIGN KEY(workflow_template_id) REFERENCES workflow_templates(id) ON DELETE RESTRICT,
  CHECK(valid_to IS NULL OR valid_to >= valid_from)
);

CREATE UNIQUE INDEX uq_application_active_workflow
ON application_workflows(application_id) WHERE is_active=1;

ALTER TABLE access_request_items ADD COLUMN workflow_template_id TEXT REFERENCES workflow_templates(id) ON DELETE RESTRICT;
ALTER TABLE access_request_items ADD COLUMN workflow_configuration_snapshot_json TEXT CHECK(workflow_configuration_snapshot_json IS NULL OR json_valid(workflow_configuration_snapshot_json));

CREATE INDEX ix_workflow_steps_template ON workflow_step_definitions(workflow_template_id, step_order);
CREATE INDEX ix_application_workflows_application ON application_workflows(application_id);
CREATE INDEX ix_requests_status_created ON access_requests(status, created_at);
CREATE INDEX ix_grants_employee_status ON access_grants(employee_profile_id, status);
CREATE INDEX ix_notifications_recipient_status ON notifications(recipient_user_id, status);
