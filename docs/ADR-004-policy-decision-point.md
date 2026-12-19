# ADR-004 — Policy Decision Point and Append-Only Decision Evidence

- **Status:** Accepted for Gate 5.2.1
- **Date:** 2026-12-04
- **Scope:** Gate 5.2.1 only; this ADR does not authorize external tool execution.

## Context

Gate 5.1.2 provides authenticated server-side sessions, RBAC permissions, object-level scope checks, immutable scope snapshots, and audit events. These controls are necessary but are distributed across route dependencies and service functions. CyberFusion needs a single deterministic decision component that can be reused by HTTP handlers and, in later units, by the worker boundary.

The project must preserve the existing controls rather than replace them. A PDP decision is not a substitute for authentication, RBAC, resource ownership checks, approved scope snapshots, or network enforcement.

## Decision

1. Implement a pure `PolicyDecisionPoint` in `app/security/policy.py`. It does not access the database, execute tools, enqueue jobs, or perform network operations.
2. Build each `PolicyContext` from server-trusted facts. Request-body flags such as `authorized`, `is_admin`, or `policy_decision` are not accepted as authority.
3. Apply **Default Deny**. Unknown actions, disabled actions, missing facts, invalid configuration, and unverified worker identities are denied.
4. Keep the action registry code-owned and immutable at runtime. The PDP snapshots its rule mapping on construction and calculates a canonical SHA-256 bundle hash. Each decision records `cyberfusion-policy/5.2.1` and the policy hash.
5. Persist each PDP decision in `policy_decisions`, separate from the general `audit_events` stream. Both records are append-only in PostgreSQL. The general audit record provides a cross-cutting audit trail; `policy_decisions` preserves structured decision evidence.
6. For an allowed operation, persist the decision and perform the protected operation in the same database transaction. For a denied operation, commit the denial record before returning the rejection. Failure to persist a decision must prevent the protected operation from proceeding.
7. Keep existing RBAC dependencies as an early enforcement layer. The PDP provides the structured, contextual decision and is called again with object-specific facts after the resource is loaded.
8. Apply the PDP to the existing Scope and Audit API actions. Assessment and Job rules are registered as contracts for later Gate 5.2 units; their lifecycle/worker PEP integrations are not yet implemented.
9. Do not provide a dynamic policy editor or let AI author or override enforcement rules in this MVP.
10. Do not connect Nmap, Nuclei, OWASP ZAP, or any external scanner in Gate 5.2.1.

## Enforcement model

- **Authentication:** existing server-side session validation.
- **RBAC:** existing role/permission mapping.
- **Object authorization:** owner/cross-owner checks using server-loaded resource facts.
- **PDP:** action-specific policy evaluation and structured decision evidence.
- **PEP:** route/service code that blocks the protected action when the PDP denies or decision persistence fails.
- **Scope:** the existing logical scope engine and immutable approval snapshot remain in place. A logical match is not execution authorization and does not replace DNS pinning or network egress controls.

## Current action registry

| Action | 5.2.1 state | Notes |
|---|---|---|
| `scope.create` | Enforced | Requires `scope:create`. |
| `scope.list` | Enforced | Requires own or cross-owner read permission. |
| `scope.read` | Enforced | Resource ownership is checked; unauthorized cross-owner reads are concealed as 404. |
| `scope.validate` | Enforced | Owner permission or explicit cross-owner approval permission. |
| `scope.approve` | Enforced | Requires approval permission, DRAFT state, and two-person approval. |
| `scope.revoke` | Enforced | Requires revoke permission and a non-revoked scope. |
| `scope.target.check` | Enforced | Permission and ownership are checked; response remains logical-only. |
| `audit.events.read` | Enforced | Requires audit read permission. |
| `assessment.*` | Registered, not route-integrated | Full PEP and lifecycle integration belongs to Gate 5.2.2. |
| `job.*` | Registered, not worker-integrated | Internal-only policy contract; queue and worker integration belong to later Gate 5.2 units. |
| `report.export` | Disabled | Explicitly denied until a separate review. |

## Decision persistence

`policy_decisions` stores the decision effect, action, policy version/hash, principal, resource references, assessment/snapshot/job references, stable reason code, request/correlation identifiers, and evaluation time. The table is designed as append-only evidence. PostgreSQL migration `0002_policy_decisions` adds an immutability trigger and revokes `UPDATE`/`DELETE` from `cf_app`.

The runtime permission command and PostgreSQL verifier include this table. The verifier checks that `cf_app` can read and append policy decisions but cannot update or delete them.

## Consequences

### Positive

- Centralized, deterministic policy decisions with a version and integrity hash.
- Explicit owner/cross-owner handling and separation-of-duties enforcement for scope approval.
- Structured allow/deny records linked to the broader audit stream.
- Later worker and job units can reuse the same PDP without giving workers or AI implicit authority.

### Trade-offs and limitations

- Policy changes require reviewed code changes and a version/hash update; there is no runtime policy editor.
- Existing endpoints are the only live PEPs in this unit. Registry entries for assessments/jobs are not proof those workflows exist.
- Scope hostname/domain decisions remain logical; DNS pinning, egress controls, sandboxing, and execution-manifest checks are still required before external scanners can run.
- PostgreSQL-specific trigger and privilege behavior must pass the repository's `postgres-runtime-qualification` CI job; SQLite tests cannot prove PostgreSQL trigger behavior.

## Verification required for closure

- Policy unit and API tests pass.
- Alembic upgrade, schema check, downgrade, and re-upgrade pass on SQLite.
- GitHub `postgres-runtime-qualification` passes against PostgreSQL 17+ after this change is pushed.
- PostgreSQL verifier confirms the immutable policy table, trigger, and `cf_app` restrictions.
- No external scanner or network execution is present in this unit.
