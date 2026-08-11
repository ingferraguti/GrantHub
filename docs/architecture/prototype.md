# GrantHub functional prototype

## Architecture and boundaries

The prototype is a two-tier web application. FastAPI owns validation, authorization, state transitions and persistence; the React client renders only actions exposed by the current identity. SQLite remains the prototype database and is accessed through the existing repository primitives and explicit application services.

External dependencies are isolated behind five replaceable boundaries:

- `DirectoryAdapter` returns read-only employee records;
- `ProvisioningAdapter` provisions or revokes external access;
- `SignatureAdapter` records a simulated non-repudiation result;
- `NotificationAdapter` currently writes in-app notifications;
- `AttachmentStorage` stores bounded, hashed files outside the database.

The supplied implementations are deterministic and synthetic. No external secrets or personal data are required.

## Lifecycle decisions

An `AccessRequest` is the practice header. Each selected application creates an independent `AccessRequestItem`, with immutable snapshots of the application, form schema and workflow configuration. A multi-application request can therefore have items at different stages.

Workflow templates support these ordered steps:

1. data-processing approval;
2. application-owner approval;
3. simulated digital signature;
4. technical execution.

Approval instances are generated on submission. Only the first unresolved step is actionable. Decisions support approve, reject and return-for-changes. A returned item can be resubmitted with new answers while retaining the original schema version.

Manual provisioning creates a technician task. Automatic provisioning invokes the adapter immediately. Mixed provisioning performs the simulated automatic operation and creates a manual verification task. An `AccessGrant` is created only after the final successful execution and remains separate from its originating request.

Revocations must reference an active grant. Automatic terminations generate revocation requests for every active grant that does not already have a pending revocation. Expiration processing marks elapsed temporary grants as expired.

## Authorization and audit

Every protected API resolves an active user and delegates decisions to the existing RBAC/ABAC service. Resource checks use application, processing-purpose, organization-unit, employee, subordinate or global scopes. Deny-by-default applies when no matching permission/scope exists.

Request reads, decisions, provisioning, grant creation, revocations, configuration publication, jobs and attachment uploads append audit events. Database triggers prevent audit updates and deletes. API payloads omit protected tax-code data, tokens and integration secrets.

The development identity header exists only outside production. Production remains designed for OIDC Authorization Code Flow with PKCE and bearer validation.

## API surface

REST resources are versioned under `/api/v1`: `applications`, `employees`, `requests`, `request-items`, `approvals`, `technical-executions`, `grants`, `notifications`, `audit`, `reports` and administrative `jobs`. FastAPI publishes the authoritative OpenAPI document.

Mutation endpoints use item or request versions where concurrent decisions could corrupt state. Errors share a code, localized message and correlation ID.

## Production gap

Industrialization requires PostgreSQL and production migrations, OIDC callback/session handling, real connector implementations, object storage and malware scanning, a durable job queue/scheduler, mail/ticket integrations, encrypted secret management, telemetry, backups, retention policies, performance tests and a formal security/privacy assessment.
