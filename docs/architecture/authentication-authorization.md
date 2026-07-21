# GrantHub authentication and authorization

## Technical decision note

GrantHub uses a provider-neutral OpenID Connect design for enterprise login and validates signed JWT bearer tokens at the API boundary in this increment. The implementation is intentionally lightweight and stdlib-based for the current Python/SQLite foundation: tests use HS256 synthetic tokens, while configuration names map to an OIDC Authorization Code + PKCE deployment with an enterprise provider. The stable external identity key is `issuer + subject`, never email.

Authorization is centralized in `AuthorizationService` and combines RBAC permissions with ABAC scopes on the concrete resource. Decisions are deny-by-default. New persistent tables are added for GrantHub system roles, permissions, role-permission mappings, temporal role assignments, and temporal authorization scopes. The existing first-increment domain entities are preserved; `users` is extended only with external identity, display name, login timestamp, and interactive-login flag.

Assumptions: the Identity Provider is OIDC-compliant (Microsoft Entra ID, Keycloak, Auth0, IdentityServer, or equivalent), publishes discovery metadata, and issues signed tokens with issuer, audience, subject, username, email, and optional employee-number claims. Full browser callback/session hardening, federated logout integration, workflow approval enforcement, administrative UI, dynamic forms, notifications, provisioning, revocation jobs, and reporting are deferred.

## Authentication strategy

Production architecture targets OIDC Authorization Code Flow with PKCE for public clients and provider-neutral configuration through environment variables. API token validation checks algorithm, signature, issuer, audience, expiration, not-before and subject. Synthetic local JWTs are available for automated tests and development only when explicitly configured.

```mermaid
sequenceDiagram
    participant B as Browser/API client
    participant GH as GrantHub
    participant IDP as OIDC Provider
    participant DB as GrantHub DB
    B->>GH: Request protected endpoint
    GH-->>B: Redirect/challenge or 401
    B->>IDP: Authorization Code + PKCE login
    IDP-->>B: Authorization code
    B->>GH: Callback / token-bearing API call
    GH->>IDP: Validate through configured trust material in production
    GH->>GH: Validate issuer, audience, signature, exp, nbf, subject
    GH->>DB: Find User by issuer + subject
    alt first login
      GH->>DB: Create User and link unambiguous EmployeeProfile
      GH->>DB: Append audit events
    else existing account
      GH->>DB: Update mutable username/email/display name
      GH->>DB: Append login audit event
    end
    GH-->>B: Minimal identity payload / protected response
```

## Identity linking

`users.external_issuer` and `users.external_subject` form a unique external identity. Username and email are mutable display/contact attributes and are updated from claims on login. Employee profile linking is attempted in order by employee-number claim, corporate username, then corporate email. Ambiguous or missing matches are not forced; accounts may remain limited without an employee profile according to configuration.

## GrantHub roles versus application roles

`ApplicationRole` remains the role requested on an external business application, such as `ERP ADMIN`. `SystemRole` is a GrantHub functional role, such as `APPLICATION_MANAGER`, with GrantHub permissions like `access-request.approve.application`. The two models are intentionally separate.

## RBAC model

The security catalog seeds these GrantHub roles: `REQUESTER`, `REQUESTER_FOR_OTHERS`, `LINE_MANAGER`, `DATA_PROCESSING_MANAGER`, `APPLICATION_MANAGER`, `APPLICATION_TECHNICIAN`, `FUNCTIONAL_ADMIN`, `TECHNICAL_ADMIN`, `AUDITOR`, `SECURITY_ADMIN`, and `SYSTEM`. Permissions are atomic (`profile.read.self`, `user-role.manage`, `audit.read`, etc.) and are mapped through `role_permissions`.

Role assignments are temporal and soft-revocable through `user_role_assignments.status`, `valid_from`, and `valid_to`; historical assignments are not physically deleted.

## ABAC scopes

`authorization_scopes` constrains a role assignment. Supported types:

* `GLOBAL`: exceptional administrative scope only for allowed administrative roles.
* `COMPANY`: matches a resource company.
* `ORGANIZATION_UNIT`: matches a specific organization unit, optionally descendants.
* `APPLICATION`: matches application-bound resources.
* `DATA_PROCESSING_PURPOSE`: matches processing purpose resources.
* `EMPLOYEE`: matches a specific employee profile.
* `SUBORDINATES`: derives access from `EmployeeProfile.manager_employee_id`.
* `SELF`: restricts operations to the current `User` or linked `EmployeeProfile`.

```mermaid
flowchart LR
    U[User] --> A[UserRoleAssignment]
    A --> R[SystemRole]
    R --> RP[RolePermission]
    RP --> P[Permission]
    A --> S[AuthorizationScope]
    S --> APP[Application]
    S --> OU[OrganizationUnit]
    S --> DP[DataProcessingPurpose]
    S --> E[EmployeeProfile]
```

## Deny-by-default and separation of duties

`AuthorizationService.can()` denies if the account is missing, non-active, lacks the permission, lacks an active temporal assignment, or lacks a matching active scope. Auditors receive read-only audit permissions, technicians do not inherit application configuration rights, technical administrators do not inherit functional-data permissions, functional administrators do not inherit technical integration rights, requesters cannot assign roles, and `SYSTEM` is marked as a system role and can be configured as non-interactive.

## Endpoints and payload minimization

The current foundation exposes endpoint-equivalent functions for `/api/me`, `/api/me/permissions`, `/api/me/scopes`, and a minimal protected role-assignment operation. `/api/me` returns only user id, username, display name, email, account status, linked employee id/number, company, primary organization unit, active GrantHub roles, effective permissions, and scope summaries. Tokens, complete claims, secrets and tax-code data are never returned.

## Audit

Security helpers append `AuditLog` records for successful login, account creation, profile linking or missed linking, non-active account attempts, role assignment, scope changes, and sensitive authorization denials. Audit metadata is sanitized and must not contain access tokens, refresh tokens, authorization codes, client secrets, or full claim sets.

## Environment configuration

See `.env.example` for issuer, audience, client id/secret placeholder, redirect and logout URIs, OIDC scopes, claim names, session duration, clock skew, local-auth flag, auto-provisioning controls, and development JWT secret placeholder. Local authentication is disabled by default and must not be enabled in production.

## Deferred components

This increment does not implement the complete approval workflow engine, application administration UI, dynamic form builder, validator/technician panels, notifications, automatic provisioning, termination revocation jobs, reporting, or provider-specific OIDC callback controllers.
