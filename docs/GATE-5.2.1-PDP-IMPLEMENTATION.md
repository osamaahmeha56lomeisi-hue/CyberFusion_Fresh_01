# Gate 5.2.1 — Policy Decision Point Implementation Record

- **Project:** CyberFusion
- **Gate:** 5.2.1 — Policy Decision Point (PDP)
- **Policy version:** `cyberfusion-policy/5.2.1`
- **Implementation date:** 2026-12-04
- **Status:** Implemented in source; PostgreSQL CI verification pending on the updated branch.

## 1. Scope of this unit

Gate 5.2.1 introduces a deterministic, fail-closed policy evaluation layer and integrates it with the existing Scope and Audit APIs. It does not implement the worker queue, assessment state machine, tool connectors, or external network execution. Those are subsequent Gate 5.2 units.

## 2. Implemented components

| Component | Files | Implementation |
|---|---|---|
| Pure PDP | `app/security/policy.py` | Immutable action rules, server-trusted context, ALLOW/DENY decisions, stable reason codes, version/hash, Default Deny. |
| Decision persistence | `app/services/policy.py` | Stores structured decision and matching general audit event; fail-closed transaction helper. |
| Decision model | `app/models/entities.py` | Append-only `PolicyDecision` model and indexes/check constraints. |
| Database migration | `migrations/versions/0002_policy_decisions.py` | Creates `policy_decisions`; adds PostgreSQL immutable trigger and revokes runtime mutation rights. |
| Existing Scope API PEPs | `app/api/routes/scopes.py`, `app/api/deps.py` | Applies PDP to create/list/read/validate/approve/revoke/target-check operations while retaining existing RBAC and CSRF controls. |
| Audit API PEP | `app/api/routes/audit.py` | Checks the `audit.events.read` action and persists decision evidence. |
| Runtime grants | `app/cli.py` | Adds `policy_decisions` to append-only runtime permission restrictions. |
| PostgreSQL verifier | `scripts/verify_postgres.py` | Checks table and trigger presence, mutation resistance, and `cf_app` access restrictions. |
| Tests | `tests/test_policy_engine.py`, `tests/test_api_gate51.py` | Unit and API tests for Default Deny, permissions, ownership, two-person approval, immutable policy configuration, internal job constraints, and decision records. |

## 3. Main controls

- Unknown or disabled actions are denied.
- The policy registry is snapshotted and immutable for each PDP instance. Context permission sets are normalized to immutable `frozenset` values.
- Policy contexts are created by trusted server code; caller-supplied authorization flags are not accepted.
- Scope reads enforce owner or explicit cross-owner permission. Unauthorized cross-owner reads are concealed as 404.
- Scope approval enforces DRAFT state and separation of duties.
- Scope revocation requires the explicit revoke permission and rejects already revoked scopes.
- Assessment creation remains disabled until Gate 5.2.2 defines the scope/snapshot-bound creation contract.
- Job enqueue rules require an approved assessment, matching assessment/scope snapshot identifiers, matching scope identity, and an allowlisted internal job type.
- Job claim rules require a registered service worker, a `QUEUED` or `RETRY_WAIT` job, an allowlisted internal job type, and no unexpired lease.
- Internal worker execution rules require a registered service worker, RUNNING assessment, matching job resource binding, matching snapshot/scope binding, an unexpired lease, matching fencing token, and allowlisted internal handler.
- The `report.export` action is disabled.
- Assessment and Job policy definitions are not live API/worker integrations yet. Their PEPs are part of later 5.2 units.
- AI has no permission to change a policy decision or run an action.

## 4. Decision evidence and transactions

Each evaluation creates a `policy_decisions` row and a corresponding `POLICY_DECISION` general audit event. Allowed decisions must remain in the same transaction as their protected mutation. Denied decisions are committed before the HTTP rejection. A persistence failure prevents the protected operation from proceeding.

The policy decision table is protected by the PostgreSQL trigger `protect_policy_decisions_mutation`; the `cf_app` role is not allowed to UPDATE or DELETE rows from this table.

## 5. Verification performed in the implementation environment

| Check | Result |
|---|---|
| Python compileall (`app`, `migrations`, `tests`, `scripts`) | PASS |
| Pytest | 47 passed in the final implementation run |
| Coverage threshold | PASS — 83.63% (minimum 80%) |
| Alembic upgrade/schema check/downgrade/re-upgrade on SQLite | PASS |
| Alembic schema drift check | PASS |
| PostgreSQL 17 runtime verifier | Not run in this environment |
| GitHub `postgres-runtime-qualification` for this new migration | Must be run after pushing this implementation |
| Ruff | Not run; executable unavailable in this environment |
| Mypy | Not run; executable unavailable in this environment |
| Docker/PostgreSQL local integration | Not run in this environment |

## 6. Known boundaries

- The earlier `verify_postgres.py` `FOR UPDATE SKIP LOCKED` probe remains a syntax check only; it does not prove functional multi-worker queue concurrency. True concurrency testing belongs to the Job Queue acceptance tests in Gate 5.2.6/5.2.7.
- This release does not add actual worker processes or tool execution.
- Current Scope membership remains a logical match. It does not pin DNS results or restrict network egress.
- The existing Scope Snapshot version (`policy-v1`) and PDP policy version (`cyberfusion-policy/5.2.1`) have separate meanings and are not automatically interchangeable.

## 7. Closure checklist

- [x] Source implementation and tests added.
- [x] SQLite Alembic lifecycle verified (upgrade, schema check, downgrade, re-upgrade, schema check).
- [x] Documentation and ADR added.
- [ ] Updated source pushed to GitHub.
- [ ] `postgres-runtime-qualification` passes with migration `0002_policy_decisions`.
- [ ] User confirms the updated workflow result; the result is not represented as independently observed until logs are available.

**Gate 5.2.1 status:** Code implemented; conditional pending PostgreSQL CI confirmation. This does not close all of Gate 5.2.
