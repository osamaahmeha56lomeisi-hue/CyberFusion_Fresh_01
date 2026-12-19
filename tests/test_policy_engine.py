from dataclasses import replace
from datetime import datetime, timedelta, timezone

import pytest

from app.security.policy import (
    POLICY_HASH,
    POLICY_VERSION,
    ActionRule,
    DecisionEffect,
    PolicyContext,
    PolicyDecisionPoint,
    PolicyReasonCode,
)


def _context(action: str, **overrides) -> PolicyContext:
    values = {
        "action": action,
        "principal_type": "USER",
        "principal_id": "user-1",
        "principal_active": True,
        "permissions": frozenset(),
    }
    values.update(overrides)
    return PolicyContext(**values)


def test_unknown_or_disabled_actions_fail_closed() -> None:
    pdp = PolicyDecisionPoint()
    unknown = pdp.evaluate(_context("scanner.execute"))
    disabled_export = pdp.evaluate(
        _context("report.export", permissions=frozenset({"report:export:any"}))
    )
    enabled_assessment_create = pdp.evaluate(
        _context("assessment.create", permissions=frozenset({"assessment:create"}))
    )
    assert unknown.effect is DecisionEffect.DENY
    assert unknown.reason_code is PolicyReasonCode.UNSUPPORTED_ACTION
    assert disabled_export.effect is DecisionEffect.DENY
    assert disabled_export.reason_code is PolicyReasonCode.UNSUPPORTED_ACTION
    assert enabled_assessment_create.effect is DecisionEffect.ALLOW


def test_missing_or_disabled_principal_is_denied() -> None:
    pdp = PolicyDecisionPoint()
    missing = pdp.evaluate(
        _context("scope.create", principal_id=None, permissions=frozenset({"scope:create"}))
    )
    disabled = pdp.evaluate(
        _context("scope.create", principal_active=False, permissions=frozenset({"scope:create"}))
    )
    assert missing.reason_code is PolicyReasonCode.AUTHENTICATION_REQUIRED
    assert disabled.reason_code is PolicyReasonCode.PRINCIPAL_DISABLED
    assert missing.effect is DecisionEffect.DENY
    assert disabled.effect is DecisionEffect.DENY


def test_missing_permission_is_denied() -> None:
    decision = PolicyDecisionPoint().evaluate(_context("scope.create"))
    assert decision.effect is DecisionEffect.DENY
    assert decision.reason_code is PolicyReasonCode.PERMISSION_MISSING


def test_scope_create_and_list_allow_with_required_rbac_permissions() -> None:
    pdp = PolicyDecisionPoint()
    create = pdp.evaluate(_context("scope.create", permissions=frozenset({"scope:create"})))
    list_own = pdp.evaluate(_context("scope.list", permissions=frozenset({"scope:read:own"})))
    assert create.effect is DecisionEffect.ALLOW
    assert list_own.effect is DecisionEffect.ALLOW
    assert create.reason_code is PolicyReasonCode.POLICY_SATISFIED


def test_scope_read_enforces_owner_or_explicit_cross_owner_permission() -> None:
    pdp = PolicyDecisionPoint()
    own = pdp.evaluate(
        _context(
            "scope.read",
            permissions=frozenset({"scope:read:own"}),
            resource_type="SCOPE",
            resource_id="scope-1",
            resource_owner_id="user-1",
        )
    )
    cross_owner_denied = pdp.evaluate(
        _context(
            "scope.read",
            permissions=frozenset({"scope:read:own"}),
            resource_type="SCOPE",
            resource_id="scope-2",
            resource_owner_id="user-2",
        )
    )
    cross_owner_allowed = pdp.evaluate(
        _context(
            "scope.read",
            permissions=frozenset({"scope:read:any"}),
            resource_type="SCOPE",
            resource_id="scope-2",
            resource_owner_id="user-2",
        )
    )
    assert own.effect is DecisionEffect.ALLOW
    assert cross_owner_denied.effect is DecisionEffect.DENY
    assert cross_owner_denied.reason_code is PolicyReasonCode.RESOURCE_ACCESS_DENIED
    assert cross_owner_allowed.effect is DecisionEffect.ALLOW
    wrong_resource_type = pdp.evaluate(
        _context(
            "scope.read",
            permissions=frozenset({"scope:read:own"}),
            resource_type="FINDING",
            resource_id="finding-1",
            resource_owner_id="user-1",
        )
    )
    assert wrong_resource_type.reason_code is PolicyReasonCode.REQUIRED_FACT_MISSING


def test_resource_owner_fact_is_required() -> None:
    decision = PolicyDecisionPoint().evaluate(
        _context("scope.read", permissions=frozenset({"scope:read:own"}), resource_type="SCOPE")
    )
    assert decision.effect is DecisionEffect.DENY
    assert decision.reason_code is PolicyReasonCode.REQUIRED_FACT_MISSING


def test_scope_approval_requires_separation_of_duties_and_draft_state() -> None:
    pdp = PolicyDecisionPoint()
    self_approval = pdp.evaluate(
        _context(
            "scope.approve",
            permissions=frozenset({"scope:approve:any"}),
            resource_type="SCOPE",
            resource_id="scope-1",
            resource_owner_id="user-1",
            resource_status="DRAFT",
        )
    )
    valid_approval = pdp.evaluate(
        _context(
            "scope.approve",
            principal_id="admin-1",
            permissions=frozenset({"scope:approve:any"}),
            resource_type="SCOPE",
            resource_id="scope-1",
            resource_owner_id="user-1",
            resource_status="DRAFT",
        )
    )
    already_active = pdp.evaluate(
        _context(
            "scope.approve",
            principal_id="admin-1",
            permissions=frozenset({"scope:approve:any"}),
            resource_type="SCOPE",
            resource_id="scope-1",
            resource_owner_id="user-1",
            resource_status="ACTIVE",
        )
    )
    assert self_approval.reason_code is PolicyReasonCode.SEPARATION_OF_DUTIES_VIOLATION
    assert valid_approval.effect is DecisionEffect.ALLOW
    assert already_active.reason_code is PolicyReasonCode.SCOPE_STATE_INVALID


def test_scope_revoke_requires_permission_and_non_revoked_state() -> None:
    denied = PolicyDecisionPoint().evaluate(
        _context(
            "scope.revoke",
            permissions=frozenset({"scope:revoke:any"}),
            resource_type="SCOPE",
            resource_id="scope-1",
            resource_owner_id="user-1",
            resource_status="REVOKED",
        )
    )
    allowed = PolicyDecisionPoint().evaluate(
        _context(
            "scope.revoke",
            permissions=frozenset({"scope:revoke:any"}),
            resource_type="SCOPE",
            resource_id="scope-1",
            resource_owner_id="user-2",
            resource_status="ACTIVE",
        )
    )
    assert denied.effect is DecisionEffect.DENY
    assert denied.reason_code is PolicyReasonCode.SCOPE_STATE_INVALID
    assert allowed.effect is DecisionEffect.ALLOW


def test_assessment_cancel_rejects_terminal_assessments() -> None:
    pdp = PolicyDecisionPoint()
    allowed = pdp.evaluate(
        _context(
            "assessment.cancel",
            permissions=frozenset({"assessment:cancel:own"}),
            resource_type="ASSESSMENT",
            resource_id="assessment-1",
            resource_owner_id="user-1",
            assessment_id="assessment-1",
            assessment_owner_id="user-1",
            assessment_status="RUNNING",
        )
    )
    denied = pdp.evaluate(
        _context(
            "assessment.cancel",
            permissions=frozenset({"assessment:cancel:own"}),
            resource_type="ASSESSMENT",
            resource_id="assessment-1",
            resource_owner_id="user-1",
            assessment_id="assessment-1",
            assessment_owner_id="user-1",
            assessment_status="COMPLETED",
        )
    )
    assert allowed.effect is DecisionEffect.ALLOW
    assert denied.effect is DecisionEffect.DENY
    assert denied.reason_code is PolicyReasonCode.ASSESSMENT_NOT_ACTIVE


def test_job_enqueue_requires_approved_assessment_and_matching_snapshot() -> None:
    base = {
        "permissions": frozenset({"job:enqueue:own"}),
        "resource_type": "ASSESSMENT",
        "resource_id": "assessment-1",
        "resource_owner_id": "user-1",
        "assessment_id": "assessment-1",
        "assessment_owner_id": "user-1",
        "assessment_status": "APPROVED",
        "assessment_scope_id": "scope-1",
        "assessment_snapshot_id": "snapshot-1",
        "scope_snapshot_id": "snapshot-1",
        "snapshot_scope_id": "scope-1",
        "job_type": "INTERNAL_NOOP",
    }
    allowed = PolicyDecisionPoint().evaluate(_context("job.enqueue", **base))
    missing = PolicyDecisionPoint().evaluate(
        _context("job.enqueue", **{**base, "scope_snapshot_id": None})
    )
    mismatch = PolicyDecisionPoint().evaluate(
        _context("job.enqueue", **{**base, "scope_snapshot_id": "snapshot-2"})
    )
    external_type = PolicyDecisionPoint().evaluate(
        _context("job.enqueue", **{**base, "job_type": "NMAP_SCAN"})
    )
    assert allowed.effect is DecisionEffect.ALLOW
    assert missing.reason_code is PolicyReasonCode.SCOPE_SNAPSHOT_MISSING
    assert mismatch.reason_code is PolicyReasonCode.SCOPE_SNAPSHOT_MISMATCH
    assert external_type.reason_code is PolicyReasonCode.UNSUPPORTED_ACTION


def test_worker_claim_and_internal_execution_are_fail_closed_without_registry_and_lease() -> None:
    pdp = PolicyDecisionPoint()
    claim = pdp.evaluate(
        _context(
            "job.claim",
            principal_type="SERVICE",
            principal_id="worker-1",
            principal_active=True,
            permissions=frozenset({"job:claim"}),
        )
    )
    assert claim.reason_code is PolicyReasonCode.WORKER_NOT_AUTHORIZED

    claim_allowed = pdp.evaluate(
        _context(
            "job.claim",
            principal_type="SERVICE",
            principal_id="worker-1",
            principal_active=True,
            permissions=frozenset({"job:claim"}),
            worker_registry_verified=True,
            resource_type="JOB",
            resource_id="job-1",
            resource_status="QUEUED",
            job_id="job-1",
            job_type="INTERNAL_NOOP",
        )
    )
    claim_leased = pdp.evaluate(
        _context(
            "job.claim",
            principal_type="SERVICE",
            principal_id="worker-1",
            principal_active=True,
            permissions=frozenset({"job:claim"}),
            worker_registry_verified=True,
            resource_type="JOB",
            resource_id="job-1",
            resource_status="QUEUED",
            job_id="job-1",
            job_type="INTERNAL_NOOP",
            job_lease_expires_at=datetime.now(timezone.utc) + timedelta(minutes=1),
        )
    )
    assert claim_allowed.effect is DecisionEffect.ALLOW
    assert claim_leased.reason_code is PolicyReasonCode.JOB_LEASE_NOT_OWNED

    execution_context = _context(
        "job.execute.internal",
        principal_type="SERVICE",
        principal_id="worker-1",
        principal_active=True,
        permissions=frozenset({"job:execute:internal"}),
        worker_registry_verified=True,
        resource_type="JOB",
        resource_id="job-1",
        assessment_id="assessment-1",
        assessment_status="RUNNING",
        assessment_scope_id="scope-1",
        assessment_snapshot_id="snapshot-1",
        scope_snapshot_id="snapshot-1",
        snapshot_scope_id="scope-1",
        job_id="job-1",
        job_type="INTERNAL_NOOP",
        job_lease_owner="worker-1",
        job_lease_expires_at=datetime.now(timezone.utc) + timedelta(minutes=1),
        job_fencing_token=7,
        presented_fencing_token=7,
        handler_name="internal.noop",
    )
    allowed = pdp.evaluate(execution_context)
    stale_fence = pdp.evaluate(replace(execution_context, presented_fencing_token=6))
    assert allowed.effect is DecisionEffect.ALLOW
    assert stale_fence.effect is DecisionEffect.DENY
    assert stale_fence.reason_code is PolicyReasonCode.JOB_LEASE_NOT_OWNED


def test_policy_hash_and_decision_metadata_are_stable_and_server_generated() -> None:
    decision = PolicyDecisionPoint().evaluate(
        _context("scope.create", permissions=frozenset({"scope:create"}))
    )
    assert decision.effect is DecisionEffect.ALLOW
    assert decision.policy_version == POLICY_VERSION
    assert decision.policy_hash == POLICY_HASH
    assert len(decision.policy_hash) == 64
    assert len(decision.decision_id) == 36
    assert decision.evaluated_at.tzinfo is not None


def test_invalid_policy_bundle_fails_closed() -> None:
    decision = PolicyDecisionPoint(rules=None).evaluate(_context("scope.create"))
    assert decision.effect is DecisionEffect.DENY
    assert decision.reason_code is PolicyReasonCode.POLICY_CONFIGURATION_ERROR


def test_context_does_not_accept_caller_supplied_authority_flags() -> None:
    with pytest.raises(TypeError):
        PolicyContext(
            action="scope.create",
            principal_id="attacker",
            principal_active=True,
            permissions=frozenset(),
            authorized=True,  # type: ignore[call-arg]
        )


def test_policy_registry_is_snapshotted_and_context_permissions_are_immutable() -> None:
    rules = {"scope.create": ActionRule(any_permissions=("scope:create",))}
    pdp = PolicyDecisionPoint(rules=rules)
    rules["scope.create"] = ActionRule(enabled=False)
    rules["scope.read"] = ActionRule(enabled=True)

    context_permissions = {"scope:create"}
    context = _context("scope.create", permissions=context_permissions)
    context_permissions.clear()

    decision = pdp.evaluate(context)
    assert decision.effect is DecisionEffect.ALLOW
    assert context.permissions == frozenset({"scope:create"})
    assert pdp.evaluate(_context("scope.read")).reason_code is PolicyReasonCode.UNSUPPORTED_ACTION


def test_worker_execution_requires_running_assessment_and_job_binding() -> None:
    base = _context(
        "job.execute.internal",
        principal_type="SERVICE",
        principal_id="worker-1",
        principal_active=True,
        permissions=frozenset({"job:execute:internal"}),
        worker_registry_verified=True,
        resource_type="JOB",
        resource_id="job-1",
        assessment_id="assessment-1",
        assessment_status="RUNNING",
        assessment_scope_id="scope-1",
        assessment_snapshot_id="snapshot-1",
        scope_snapshot_id="snapshot-1",
        snapshot_scope_id="scope-1",
        job_id="job-1",
        job_type="INTERNAL_NOOP",
        job_lease_owner="worker-1",
        job_lease_expires_at=datetime.now(timezone.utc) + timedelta(minutes=1),
        job_fencing_token=4,
        presented_fencing_token=4,
        handler_name="internal.noop",
    )
    denied_status = PolicyDecisionPoint().evaluate(replace(base, assessment_status="APPROVED"))
    denied_binding = PolicyDecisionPoint().evaluate(replace(base, resource_id="job-2"))
    assert denied_status.reason_code is PolicyReasonCode.ASSESSMENT_NOT_ACTIVE
    assert denied_binding.reason_code is PolicyReasonCode.REQUIRED_FACT_MISSING


def test_worker_execution_rejects_expired_or_naive_lease() -> None:
    base = _context(
        "job.execute.internal",
        principal_type="SERVICE",
        principal_id="worker-1",
        principal_active=True,
        permissions=frozenset({"job:execute:internal"}),
        worker_registry_verified=True,
        resource_type="JOB",
        resource_id="job-1",
        assessment_id="assessment-1",
        assessment_status="RUNNING",
        assessment_scope_id="scope-1",
        assessment_snapshot_id="snapshot-1",
        scope_snapshot_id="snapshot-1",
        snapshot_scope_id="scope-1",
        job_id="job-1",
        job_type="INTERNAL_NOOP",
        job_lease_owner="worker-1",
        job_lease_expires_at=datetime.now(timezone.utc) - timedelta(seconds=1),
        job_fencing_token=1,
        presented_fencing_token=1,
        handler_name="internal.noop",
    )
    pdp = PolicyDecisionPoint()
    expired = pdp.evaluate(base)
    naive = pdp.evaluate(
        replace(
            base,
            job_lease_expires_at=datetime.now().replace(tzinfo=None) + timedelta(minutes=1),
        )
    )
    assert expired.reason_code is PolicyReasonCode.JOB_LEASE_NOT_OWNED
    assert naive.reason_code is PolicyReasonCode.POLICY_CONFIGURATION_ERROR
