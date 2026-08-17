-- GDPR-oriented software inventory and Article 30 processing register.
-- Application privacy profiles describe the technical system; processing
-- records describe the controller/processor activity and remain separate.
CREATE TABLE application_privacy_profiles(
  id TEXT PRIMARY KEY,
  application_id TEXT NOT NULL,
  configuration_version INTEGER NOT NULL,
  processes_personal_data INTEGER NOT NULL DEFAULT 0,
  data_subject_categories_json TEXT NOT NULL DEFAULT '[]' CHECK(json_valid(data_subject_categories_json)),
  personal_data_categories_json TEXT NOT NULL DEFAULT '[]' CHECK(json_valid(personal_data_categories_json)),
  special_category_data INTEGER NOT NULL DEFAULT 0,
  criminal_offence_data INTEGER NOT NULL DEFAULT 0,
  recipient_categories_json TEXT NOT NULL DEFAULT '[]' CHECK(json_valid(recipient_categories_json)),
  hosting_locations_json TEXT NOT NULL DEFAULT '[]' CHECK(json_valid(hosting_locations_json)),
  transfers_outside_eea INTEGER NOT NULL DEFAULT 0,
  transfer_countries_json TEXT NOT NULL DEFAULT '[]' CHECK(json_valid(transfer_countries_json)),
  transfer_safeguards TEXT,
  retention_policy TEXT,
  security_measures_json TEXT NOT NULL DEFAULT '[]' CHECK(json_valid(security_measures_json)),
  supplier_name TEXT,
  supplier_role TEXT CHECK(supplier_role IS NULL OR supplier_role IN ('NONE','PROCESSOR','SUB_PROCESSOR','INDEPENDENT_CONTROLLER')),
  article_28_agreement_reference TEXT,
  privacy_contact TEXT,
  last_assessment_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY(application_id) REFERENCES applications(id) ON DELETE RESTRICT,
  UNIQUE(application_id,configuration_version),
  CHECK(transfers_outside_eea=0 OR json_array_length(transfer_countries_json)>0)
);

CREATE TABLE processing_register_records(
  id TEXT PRIMARY KEY,
  data_processing_id TEXT NOT NULL UNIQUE,
  record_number TEXT NOT NULL UNIQUE,
  record_role TEXT NOT NULL DEFAULT 'CONTROLLER' CHECK(record_role IN ('CONTROLLER','PROCESSOR')),
  status TEXT NOT NULL DEFAULT 'DRAFT' CHECK(status IN ('DRAFT','PUBLISHED','REVIEW_REQUIRED','RETIRED')),
  controller_name TEXT NOT NULL,
  controller_contact TEXT NOT NULL,
  joint_controllers_json TEXT NOT NULL DEFAULT '[]' CHECK(json_valid(joint_controllers_json)),
  representative_contact TEXT,
  dpo_contact TEXT,
  purposes_json TEXT NOT NULL CHECK(json_valid(purposes_json) AND json_array_length(purposes_json)>0),
  legal_bases_json TEXT NOT NULL CHECK(json_valid(legal_bases_json) AND json_array_length(legal_bases_json)>0),
  data_subject_categories_json TEXT NOT NULL CHECK(json_valid(data_subject_categories_json) AND json_array_length(data_subject_categories_json)>0),
  personal_data_categories_json TEXT NOT NULL CHECK(json_valid(personal_data_categories_json) AND json_array_length(personal_data_categories_json)>0),
  special_category_conditions_json TEXT NOT NULL DEFAULT '[]' CHECK(json_valid(special_category_conditions_json)),
  recipient_categories_json TEXT NOT NULL DEFAULT '[]' CHECK(json_valid(recipient_categories_json)),
  third_country_transfers_json TEXT NOT NULL DEFAULT '[]' CHECK(json_valid(third_country_transfers_json)),
  erasure_time_limits TEXT NOT NULL,
  security_measures_json TEXT NOT NULL CHECK(json_valid(security_measures_json) AND json_array_length(security_measures_json)>0),
  processing_categories_json TEXT NOT NULL DEFAULT '[]' CHECK(json_valid(processing_categories_json)),
  dpia_required INTEGER NOT NULL DEFAULT 0,
  dpia_status TEXT NOT NULL DEFAULT 'NOT_REQUIRED' CHECK(dpia_status IN ('NOT_REQUIRED','TO_ASSESS','IN_PROGRESS','COMPLETED','REVIEW_REQUIRED')),
  dpia_reference TEXT,
  risk_level TEXT NOT NULL DEFAULT 'MEDIUM' CHECK(risk_level IN ('LOW','MEDIUM','HIGH','VERY_HIGH')),
  notes TEXT,
  version INTEGER NOT NULL DEFAULT 1,
  first_created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  last_updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  last_reviewed_at TEXT,
  next_review_at TEXT,
  published_at TEXT,
  FOREIGN KEY(data_processing_id) REFERENCES data_processings(id) ON DELETE RESTRICT,
  CHECK(dpia_status!='COMPLETED' OR dpia_reference IS NOT NULL)
);

CREATE TABLE processing_register_versions(
  id TEXT PRIMARY KEY,
  processing_register_record_id TEXT NOT NULL,
  version INTEGER NOT NULL,
  snapshot_json TEXT NOT NULL CHECK(json_valid(snapshot_json)),
  changed_by_user_id TEXT,
  change_reason TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY(processing_register_record_id) REFERENCES processing_register_records(id) ON DELETE RESTRICT,
  FOREIGN KEY(changed_by_user_id) REFERENCES users(id) ON DELETE SET NULL,
  UNIQUE(processing_register_record_id,version)
);

CREATE INDEX ix_application_privacy_application ON application_privacy_profiles(application_id,configuration_version);
CREATE INDEX ix_processing_register_status ON processing_register_records(status,last_updated_at);
CREATE INDEX ix_processing_register_review ON processing_register_records(next_review_at,status);
