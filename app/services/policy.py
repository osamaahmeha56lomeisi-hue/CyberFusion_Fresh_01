"""Persistence adapter and enforcement helper for the Policy Decision Point."""

from __future__ import annotations

from uuid import UUID

from fastapi import HTTPException
from sqlalchemy.orm import Session

from app.models import PolicyDecision as PolicyDecisionRow
from app.security.policy import (
    DecisionEffect,
    PolicyContext,
    PolicyDecision,
    policy_decision_point,
)
from app.services.audit import record_audit_event


def _uuid_or_none(value: str | None) -> UUID | None:
    if value is None:
        return None
    try:
        return UUID(value)
    except (TypeError, ValueError):
        return None


def evaluate_and_record_policy(
    db: Session,
    context: PolicyContext,
) -> PolicyDecision:
    """Evaluate and append the decision plus its security audit event.

    The caller owns the transaction. On ALLOW, the caller must keep this
    transaction open and commit the protected action together with the decision.
    On DENY, callers should commit the decision before returning the rejection.
    Flush errors intentionally propagate: no protected action may proceed if
    durable decision/audit persistence cannot be staged.
    """

    decision = policy_decision_point.evaluate(context)
    actor_user_id = (
        _uuid_or_none(context.principal_id) if context.principal_type == "USER" else None
    )
    db.add(
        PolicyDecisionRow(
            id=UUID(decision.decision_id),
            effect=decision.effect.value,
            action=decision.action,
            policy_version=decision.policy_version,
            policy_hash=decision.policy_hash,
            principal_type=(
                context.principal_type
                if context.principal_type in {"USER", "SERVICE", "SYSTEM", "ANONYMOUS"}
                else "ANONYMOUS"
            ),
            principal_id=context.principal_id,
            actor_user_id=actor_user_id,
            resource_type=context.resource_type,
            resource_id=context.resource_id,
            assessment_id=context.assessment_id,
            scope_snapshot_id=context.scope_snapshot_id or context.assessment_snapshot_id,
            job_id=context.job_id,
            reason_code=decision.reason_code.value,
            request_id=context.request_id,
            correlation_id=context.correlation_id,
            metadata_json={
                "decision_id": decision.decision_id,
                "effect": decision.effect.value,
                "reason_code": decision.reason_code.value,
                "policy_version": decision.policy_version,
                "policy_hash": decision.policy_hash,
            },
            evaluated_at=decision.evaluated_at,
        )
    )
    record_audit_event(
        db,
        action="POLICY_DECISION",
        result="SUCCESS" if decision.effect is DecisionEffect.ALLOW else "DENIED",
        actor_type=(
            context.principal_type
            if context.principal_type in {"USER", "SERVICE", "SYSTEM", "ANONYMOUS"}
            else "ANONYMOUS"
        ),
        actor_user_id=actor_user_id,
        resource_type=context.resource_type,
        resource_id=_uuid_or_none(context.resource_id),
        request_id=context.request_id,
        correlation_id=context.correlation_id,
        metadata={
            "decision_id": decision.decision_id,
            "action": decision.action,
            "effect": decision.effect.value,
            "reason_code": decision.reason_code.value,
            "policy_version": decision.policy_version,
            "policy_hash": decision.policy_hash,
        },
    )
    db.flush()
    return decision


def enforce_policy_or_raise(
    db: Session,
    context: PolicyContext,
    *,
    deny_status_code: int = 403,
    conceal_resource: bool = False,
    external_detail: str = "Policy denied",
) -> PolicyDecision:
    """Persist a decision and raise a safe HTTP error unless explicitly allowed."""

    decision = evaluate_and_record_policy(db, context)
    if decision.effect is DecisionEffect.DENY:
        # Commit the deny record independently of the rejected operation.
        db.commit()
        status_code = 404 if conceal_resource and decision.reason_code.value in {
            "RESOURCE_ACCESS_DENIED",
            "PERMISSION_MISSING",
        } else deny_status_code
        raise HTTPException(status_code=status_code, detail=external_detail)
    return decision
