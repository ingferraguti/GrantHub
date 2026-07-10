# GrantHub domain model foundation

## Preliminary analysis and stack decision

The repository initially contained only `README.md` and `LICENSE`, with no application framework, ORM, migration tool, or test harness already configured. This first increment therefore creates a deliberately small Python 3.12 foundation using only the standard library `sqlite3` module plus `pytest`, which was already available in the environment. It does not introduce an ORM, web framework, authentication, workflow engine, API layer, or user interface.

The persistent schema is managed by ordered SQL migrations in `migrations/`. The migration runner records applied scripts in `schema_migrations` and enables SQLite foreign keys on every connection. SQLite was selected for the baseline because it is zero-configuration for development and tests while still supporting foreign keys, check constraints, JSON validation via JSON1, triggers, and partial unique indexes.

## Aggregates and main concepts

GrantHub separates identity, directory data, request lifecycle, grants, revocations, integrations, attachments, notifications, and audit events.

- `User` is the GrantHub account allowed to access the application. It stores an identity-provider subject/username, email, account status, optional link to an employee profile, and timestamps. No password field is present.
- `EmployeeProfile` is the synthetic corporate directory person. It can exist without a GrantHub account and contains minimized/protected tax-code data, source identifiers, company, organization, manager, relationship dates, and synchronization metadata.
- `OrganizationUnit` models a recursive hierarchy through `parent_id`, with no fixed number of levels.
- `Application`, `ApplicationRole`, and `ApplicationFormField` represent the application catalog, requestable roles, and versioned dynamic form configuration.
- `DataProcessingPurpose` captures privacy/data-processing purposes assignable to request items and effective grants.
- `AccessRequest` is the practice header and aggregate root for a request number, requester, target employee, overall status, origin, correlation ID, and optimistic-locking version.
- `AccessRequestItem` is the per-application line inside a request. Approvals, technical executions, form submissions, selected roles, organization units, and purposes are attached to the item rather than only to the header.
- `AccessGrant` is the effective entitlement held by an employee. It is distinct from the request that created it and has its own lifecycle state and optimistic-locking version.
- `AccessRevocation` starts from an existing grant and links the revocation request item to the grant being revoked.
- `ApprovalStep`, `TechnicalExecution`, and `IntegrationJob` are modeled for future workflow/provisioning increments but no workflow engine, scheduler, or external connector is implemented here.
- `DigitalSignature`, `Attachment`, and `Notification` are metadata-only foundations. Attachments store storage keys and hashes, not binary file contents.
- `AuditLog` is append-only and distinguishes functional from technical audit events.

## AccessRequest, AccessRequestItem, and AccessGrant

`AccessRequest` is the overall practice: it answers who asked, for whom, why, from which channel, and what the aggregate state is. `AccessRequestItem` answers which application is involved and preserves snapshots of the application code/name/configuration version used at request time. A single request can contain multiple items, allowing different applications to follow different approval and execution paths.

`AccessGrant` is not a request item. It represents an effective entitlement after provisioning and references the originating item for traceability. Multiple roles, organization units, or purposes are represented as distinct grant records for the same employee/application, role, organization unit, and purpose combination. A partial unique index prevents duplicate active grants for the same combination.

## Dynamic forms and JSON schema decision

The baseline uses `ApplicationFormField` rows for current versioned form configuration and `ApplicationFormSubmission` for immutable submitted data. Each submission stores:

- `schema_version`;
- `schema_snapshot_json`, containing the form schema as understood at submission time;
- `answers_json`, containing submitted answers;
- `searchable_attributes_json`, reserved for selected denormalized values that must be indexed or searched later.

This avoids an overly fragmented EAV model while preserving historical meaning when the current form configuration changes. JSON columns are text columns guarded by `json_valid()` because SQLite is the selected baseline database.

The expected JSON shape is intentionally simple in this increment:

```json
{
  "fields": [
    {"key": "businessReason", "type": "TEXTAREA", "label": "Business reason", "required": true}
  ]
}
```

Answers use field keys as object keys:

```json
{"businessReason": "Synthetic business justification"}
```

## Versioning and snapshots

Configuration entities include stable codes and configuration versions. Historical request item role selections and request items store code/name/version snapshots so later catalog changes do not rewrite the history of submitted requests. Optimistic-locking integer `version` columns are present on `access_requests`, `access_request_items`, and `access_grants`; transition enforcement will be implemented by future domain services.

## Deletion and historical retention

Foreign keys for historical objects use `ON DELETE RESTRICT` unless the relationship is intentionally optional, such as a nullable actor or assignee using `ON DELETE SET NULL`. Requests, request items, approvals, executions, grants, revocations, and audit records are retained through explicit states rather than broad soft delete. Configuration objects use active/status flags where historical configuration may need to remain available.

## States

The schema constrains the core request type, request status, approval status, grant status, provisioning mode, form field type, and origin channel. Python `StrEnum` definitions centralize the main values for domain code and tests. The complete state machine is not implemented in this increment; the model is prepared for future services to control transitions.

## Main invariants

Implemented invariants include:

1. request headers require requester and target employee foreign keys;
2. submitted requests must contain at least one item through the repository-level `submit_request` operation;
3. request items require both request and application foreign keys;
4. expiration dates cannot precede start/activation dates;
5. requested roles are validated by repository logic to belong to the item application;
6. revocations require an existing access grant;
7. revoked grants must have a revocation date;
8. completed requests must have a completion date;
9. stable catalog codes are unique in their proper scope;
10. snapshots are stored on historical item-role and form-submission records;
11. audit logs are protected by repository policy and SQLite triggers that block updates and deletes;
12. historical references avoid uncontrolled cascade deletion.

Validity of selected organization units and processing purposes at the exact request date is documented as a domain invariant for the future service layer. SQLite check constraints cover local date ordering, while cross-row temporal checks will be enforced by domain services or database-specific integration tests when a production database is selected.

## Mermaid ER diagram

```mermaid
erDiagram
    EMPLOYEE_PROFILES ||--o{ USERS : "may own account"
    EMPLOYEE_PROFILES ||--o{ EMPLOYEE_PROFILES : manages
    ORGANIZATION_UNITS ||--o{ ORGANIZATION_UNITS : parent
    APPLICATIONS ||--o{ APPLICATION_ROLES : defines
    APPLICATIONS ||--o{ APPLICATION_FORM_FIELDS : configures
    USERS ||--o{ ACCESS_REQUESTS : requests
    EMPLOYEE_PROFILES ||--o{ ACCESS_REQUESTS : target
    ACCESS_REQUESTS ||--o{ ACCESS_REQUEST_ITEMS : contains
    APPLICATIONS ||--o{ ACCESS_REQUEST_ITEMS : requested
    ACCESS_REQUEST_ITEMS ||--o{ ACCESS_REQUEST_ITEM_ROLES : selects
    APPLICATION_ROLES ||--o{ ACCESS_REQUEST_ITEM_ROLES : snapshotted
    ACCESS_REQUEST_ITEMS ||--o{ ACCESS_REQUEST_ITEM_ORGANIZATION_UNITS : scopes
    ORGANIZATION_UNITS ||--o{ ACCESS_REQUEST_ITEM_ORGANIZATION_UNITS : selected
    ACCESS_REQUEST_ITEMS ||--o{ ACCESS_REQUEST_ITEM_PURPOSES : purposes
    DATA_PROCESSING_PURPOSES ||--o{ ACCESS_REQUEST_ITEM_PURPOSES : selected
    ACCESS_REQUEST_ITEMS ||--|| APPLICATION_FORM_SUBMISSIONS : answers
    ACCESS_REQUEST_ITEMS ||--o{ APPROVAL_STEPS : approves
    ACCESS_REQUEST_ITEMS ||--o{ TECHNICAL_EXECUTIONS : executes
    TECHNICAL_EXECUTIONS ||--o{ INTEGRATION_JOBS : drives
    EMPLOYEE_PROFILES ||--o{ ACCESS_GRANTS : holds
    APPLICATIONS ||--o{ ACCESS_GRANTS : grants
    APPLICATION_ROLES ||--o{ ACCESS_GRANTS : role
    ACCESS_REQUEST_ITEMS ||--o{ ACCESS_GRANTS : originates
    ACCESS_GRANTS ||--o{ ACCESS_REVOCATIONS : revoked_by
    ACCESS_REQUEST_ITEMS ||--o{ ACCESS_REVOCATIONS : revocation_item
    ACCESS_REQUESTS ||--o{ DIGITAL_SIGNATURES : may_require
    APPROVAL_STEPS ||--o{ DIGITAL_SIGNATURES : may_require
    USERS ||--o{ NOTIFICATIONS : receives
    USERS ||--o{ AUDIT_LOGS : actor
```

## Limits of this first increment

This increment intentionally does not implement authentication or SSO, RBAC/ABAC, complete application APIs, UI, workflow orchestration, notification sending, scheduled jobs, LDAP/Active Directory synchronization, or external application integrations. It provides only the domain persistence foundation, synthetic development data, documentation, and model-level tests needed by later increments.
