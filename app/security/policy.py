"""Deterministic, fail-closed policy decision logic.

This module is deliberately pure: it does not access the database, mutate state,
write audit records, enqueue work, or execute tools. Callers must populate the
context from authenticated principals and server-loaded database records.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import StrEnum
from types import MappingProxyType
from typing import Mapping
from uuid import uuid4


class DecisionEffect(StrEnum):
    ALLOW = "ALLOW"
    DENY = "DENY"


class PolicyReasonCode(StrEnum):
    POLICY_SATISFIED = "POLICY_SATISFIED"
    AUTHENTICATION_REQUIRED = "AUTHENTICATION_REQUIRED"
    PRINCIPAL_DISABLED = "PRINCIPAL_DISABLED"
    PERMISSION_MISSING = "PERMISSION_MISSING"
    RESOURCE_ACCESS_DENIED = "RESOURCE_ACCESS_DENIED"
    ASSESSMENT_NOT_ACTIVE = "ASSESSMENT_NOT_ACTIVE"
    ASSESSMENT_STATE_TRANSITION_INVALID = "ASSESSMENT_STATE_TRANSITION_INVALID"
    SCOPE_SNAPSHOT_MISSING = "SCOPE_SNAPSHOT_MISSING"
    SCOPE_SNAPSHOT_MISMATCH = "SCOPE_SNAPSHOT_MISMATCH"
    TARGET_OUT_OF_SCOPE = "TARGET_OUT_OF_SCOPE"
    JOB_LEASE_NOT_OWNED = "JOB_LEASE_NOT_OWNED"
    WORKER_NOT_AUTHORIZED = "WORKER_NOT_AUTHORIZED"
    UNSUPPORTED_ACTION = "UNSUPPORTED_ACTION"
    POLICY_CONFIGURATION_ERROR = "POLICY_CONFIGURATION_ERROR"
    REQUIRED_FACT_MISSING = "REQUIRED_FACT_MISSING"
    SEPARATION_OF_DUTIES_VIOLATION = "SEPARATION_OF_DUTIES_VIOLATION"
    SCOPE_STATE_INVALID = "SCOPE_STATE_INVALID"


POLICY_VERSION = "cyberfusion-policy/5.3.0"


@dataclass(frozen=True, slots=True)
class PolicyContext:
    """Server-created facts for one policy evaluation.

    Do not construct this object by copying request-body fields. `permissions`,
    ownership, statuses, snapshots, and lease data must be loaded or derived by
    trusted application/worker code.
    """

    action: str
    principal_type: str = "USER"
    principal_id: str | None = None
    principal_active: bool = False
    permissions: frozenset[str] = frozenset()
    resource_type: str | None = None
    resource_id: str | None = None
    resource_owner_id: str | None = None
    resource_status: str | None = None
    assessment_id: str | None = None
    assessment_owner_id: str | None = None
    assessment_status: str | None = None
    assessment_scope_id: str | None = None
    assessment_snapshot_id: str | None = None
    scope_snapshot_id: str | None = None
    snapshot_scope_id: str | None = None
    job_id: str | None = None
    job_type: str | None = None
    worker_registry_verified: bool = False
    job_lease_owner: str | None = None
    job_lease_expires_at: datetime | None = None
    job_fencing_token: int | None = None
    presented_fencing_token: int | None = None
    handler_name: str | None = None
    request_id: str | None = None
    correlation_id: str | None = None

    def __post_init__(self) -> None:
        try:
            normalized_permissions = frozenset(self.permissions)
        except TypeError as exc:
            raise ValueError("permissions must be an iterable of permission keys") from exc
        if any(not isinstance(item, str) or not item for item in normalized_permissions):
            raise ValueError("permissions must contain non-empty strings")
        object.__setattr__(self, "permissions", normalized_permissions)


@dataclass(frozen=True, slots=True)
class PolicyDecision:
    decision_id: str
    effect: DecisionEffect
    reason_code: PolicyReasonCode
    action: str
    policy_version: str
    policy_hash: str
    evaluated_at: datetime


@dataclass(frozen=True, slots=True)
class ActionRule:
    """Immutable, code-owned rule for a single registered action."""

    any_permissions: tuple[str, ...] = ()
    owner_permissions: tuple[str, ...] = ()
    cross_owner_permissions: tuple[str, ...] = ()
    requires_resource_owner: bool = False
    expected_resource_type: str | None = None
    requires_assessment: bool = False
    requires_snapshot: bool = False
    enabled: bool = True
    allowed_resource_statuses: tuple[str, ...] = ()
    denied_resource_statuses: tuple[str, ...] = ()
    allowed_assessment_statuses: tuple[str, ...] = ()
    terminal_assessment_statuses: tuple[str, ...] = ()
    worker_only: bool = False
    internal_job_only: bool = False

    def __post_init__(self) -> None:
        tuple_fields = (
            "any_permissions",
            "owner_permissions",
            "cross_owner_permissions",
            "allowed_resource_statuses",
            "denied_resource_statuses",
            "allowed_assessment_statuses",
            "terminal_assessment_statuses",
        )
        for field_name in tuple_fields:
            value = getattr(self, field_name)
            if not isinstance(value, tuple) or any(
                not isinstance(item, str) or not item for item in value
            ):
                raise ValueError(f"{field_name} must be a tuple of non-empty strings")
        if self.expected_resource_type is not None and (
            not isinstance(self.expected_resource_type, str) or not self.expected_resource_type
        ):
            raise ValueError("expected_resource_type must be a non-empty string or None")
        boolean_fields = (
            "requires_resource_owner",
            "requires_assessment",
            "requires_snapshot",
            "enabled",
            "worker_only",
            "internal_job_only",
        )
        if any(type(getattr(self, field_name)) is not bool for field_name in boolean_fields):
            raise ValueError("Policy rule flags must be booleans")

    def canonical_value(self) -> dict[str, object]:
        return {
            "any_permissions": sorted(self.any_permissions),
            "owner_permissions": sorted(self.owner_permissions),
            "cross_owner_permissions": sorted(self.cross_owner_permissions),
            "requires_resource_owner": self.requires_resource_owner,
            "expected_resource_type": self.expected_resource_type,
            "requires_assessment": self.requires_assessment,
            "requires_snapshot": self.requires_snapshot,
            "enabled": self.enabled,
            "allowed_resource_statuses": sorted(self.allowed_resource_statuses),
            "denied_resource_statuses": sorted(self.denied_resource_statuses),
            "allowed_assessment_statuses": sorted(self.allowed_assessment_statuses),
            "terminal_assessment_statuses": sorted(self.terminal_assessment_statuses),
            "worker_only": self.worker_only,
            "internal_job_only": self.internal_job_only,
        }


_INTERNAL_JOB_TYPES = ("INTERNAL_NOOP", "INTERNAL_POLICY_SELF_TEST")
_INTERNAL_HANDLERS = ("internal.noop", "internal.policy_self_test")
_TERMINAL_ASSESSMENT_STATUSES = ("COMPLETED", "PARTIAL", "FAILED", "CANCELLED")

_ACTION_RULES: dict[str, ActionRule] = {
    # Existing Gate 5.1 scope operations are the first live enforcement points.
    "scope.create": ActionRule(any_permissions=("scope:create",)),
    "scope.list": ActionRule(any_permissions=("scope:read:own", "scope:read:any")),
    "scope.read": ActionRule(
        any_permissions=("scope:read:own", "scope:read:any"),
        owner_permissions=("scope:read:own",),
        cross_owner_permissions=("scope:read:any",),
        requires_resource_owner=True,
        expected_resource_type="SCOPE",
    ),
    "scope.validate": ActionRule(
        any_permissions=("scope:validate:own", "scope:approve:any"),
        owner_permissions=("scope:validate:own",),
        cross_owner_permissions=("scope:approve:any",),
        requires_resource_owner=True,
        expected_resource_type="SCOPE",
    ),
    "scope.approve": ActionRule(
        any_permissions=("scope:approve:any",),
        cross_owner_permissions=("scope:approve:any",),
        requires_resource_owner=True,
        expected_resource_type="SCOPE",
        allowed_resource_statuses=("DRAFT",),
    ),
    "scope.revoke": ActionRule(
        any_permissions=("scope:revoke:any",),
        cross_owner_permissions=("scope:revoke:any",),
        requires_resource_owner=True,
        expected_resource_type="SCOPE",
        denied_resource_statuses=("REVOKED",),
    ),
    "scope.target.check": ActionRule(
        any_permissions=("scope:read:own", "scope:read:any"),
        owner_permissions=("scope:read:own",),
        cross_owner_permissions=("scope:read:any",),
        requires_resource_owner=True,
        expected_resource_type="SCOPE",
    ),
    "audit.events.read": ActionRule(any_permissions=("audit:read:any",)),
    # Gate 5.2.2 user-facing assessment lifecycle. Creation is further bound
    # to an ACTIVE scope and verified immutable snapshot by the service layer.
    "assessment.create": ActionRule(any_permissions=("assessment:create",)),
    "assessment.list": ActionRule(any_permissions=("assessment:read:own", "assessment:read:any")),
    "assessment.validate": ActionRule(
        any_permissions=("assessment:validate:own",),
        owner_permissions=("assessment:validate:own",),
        requires_resource_owner=True,
        expected_resource_type="ASSESSMENT",
        requires_assessment=True,
        allowed_assessment_statuses=("DRAFT",),
    ),
    "assessment.approve": ActionRule(
        any_permissions=("assessment:approve:any",),
        cross_owner_permissions=("assessment:approve:any",),
        requires_resource_owner=True,
        expected_resource_type="ASSESSMENT",
        requires_assessment=True,
        allowed_assessment_statuses=("VALIDATED",),
    ),
    "assessment.read": ActionRule(
        any_permissions=("assessment:read:own", "assessment:read:any"),
        owner_permissions=("assessment:read:own",),
        cross_owner_permissions=("assessment:read:any",),
        requires_resource_owner=True,
        expected_resource_type="ASSESSMENT",
        requires_assessment=True,
    ),
    "assessment.cancel": ActionRule(
        any_permissions=("assessment:cancel:own", "assessment:cancel:any"),
        owner_permissions=("assessment:cancel:own",),
        cross_owner_permissions=("assessment:cancel:any",),
        requires_resource_owner=True,
        expected_resource_type="ASSESSMENT",
        requires_assessment=True,
        terminal_assessment_statuses=_TERMINAL_ASSESSMENT_STATUSES,
    ),
    # Jobs remain internal-only. Worker registration and fencing are supplied
    # by later Gate 5.2 units; absent trusted facts therefore fail closed.
    "job.enqueue": ActionRule(
        any_permissions=("job:enqueue:own", "job:enqueue:any"),
        owner_permissions=("job:enqueue:own",),
        cross_owner_permissions=("job:enqueue:any",),
        requires_resource_owner=True,
        expected_resource_type="ASSESSMENT",
        requires_assessment=True,
        requires_snapshot=True,
        allowed_assessment_statuses=("APPROVED",),
        internal_job_only=True,
    ),
    "job.claim": ActionRule(
        any_permissions=("job:claim",),
        expected_resource_type="JOB",
        allowed_resource_statuses=("QUEUED", "RETRY_WAIT"),
        worker_only=True,
        internal_job_only=True,
    ),
    "job.execute.internal": ActionRule(
        any_permissions=("job:execute:internal",),
        expected_resource_type="JOB",
        requires_assessment=True,
        requires_snapshot=True,
        allowed_assessment_statuses=("RUNNING",),
        terminal_assessment_statuses=_TERMINAL_ASSESSMENT_STATUSES,
        worker_only=True,
        internal_job_only=True,
    ),
    "finding.read": ActionRule(
        any_permissions=("finding:read:own", "finding:read:any"),
        owner_permissions=("finding:read:own",),
        cross_owner_permissions=("finding:read:any",),
        requires_resource_owner=True,
        expected_resource_type="FINDING",
    ),
    # A report/export path is intentionally disabled until its own review.
    "report.export": ActionRule(enabled=False),
}

ACTION_RULES: Mapping[str, ActionRule] = MappingProxyType(dict(_ACTION_RULES))


def _calculate_policy_hash(rules: Mapping[str, ActionRule]) -> str:
    canonical = {
        "version": POLICY_VERSION,
        "actions": {name: rules[name].canonical_value() for name in sorted(rules)},
        "internal_job_types": sorted(_INTERNAL_JOB_TYPES),
        "internal_handlers": sorted(_INTERNAL_HANDLERS),
    }
    encoded = json.dumps(canonical, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


POLICY_HASH = _calculate_policy_hash(ACTION_RULES)


class PolicyDecisionPoint:
    """Evaluate registered actions against trusted server-side context."""

    def __init__(self, rules: Mapping[str, ActionRule] | None = ACTION_RULES) -> None:
        self._rules: Mapping[str, ActionRule] | None = None
        try:
            if rules is None or not isinstance(rules, Mapping) or not rules:
                raise ValueError("Policy rules are missing or invalid")
            immutable_rules: dict[str, ActionRule] = {}
            for action_name, action_rule in rules.items():
                if (
                    not isinstance(action_name, str)
                    or not action_name
                    or not isinstance(action_rule, ActionRule)
                ):
                    raise ValueError("Policy registry contains an invalid action rule")
                immutable_rules[action_name] = action_rule
            self._rules = MappingProxyType(immutable_rules)
            self._policy_hash = _calculate_policy_hash(self._rules)
            self._configuration_valid = True
        except Exception:
            self._rules = None
            self._policy_hash = hashlib.sha256(b"invalid-policy-configuration").hexdigest()
            self._configuration_valid = False

    def evaluate(self, context: PolicyContext) -> PolicyDecision:
        now = datetime.now(timezone.utc)
        try:
            if not self._configuration_valid or self._rules is None:
                return self._deny(context, PolicyReasonCode.POLICY_CONFIGURATION_ERROR, now)
            if not isinstance(context, PolicyContext):
                return self._deny(context, PolicyReasonCode.POLICY_CONFIGURATION_ERROR, now)
            rule = self._rules.get(context.action)
            if rule is None or not rule.enabled:
                return self._deny(context, PolicyReasonCode.UNSUPPORTED_ACTION, now)
            if not context.principal_id:
                return self._deny(context, PolicyReasonCode.AUTHENTICATION_REQUIRED, now)
            if context.principal_type not in {"USER", "SERVICE", "SYSTEM"}:
                return self._deny(context, PolicyReasonCode.AUTHENTICATION_REQUIRED, now)
            if not context.principal_active:
                return self._deny(context, PolicyReasonCode.PRINCIPAL_DISABLED, now)
            if rule.worker_only:
                if context.principal_type != "SERVICE" or not context.worker_registry_verified:
                    return self._deny(context, PolicyReasonCode.WORKER_NOT_AUTHORIZED, now)
            if rule.any_permissions and not set(rule.any_permissions).intersection(
                context.permissions
            ):
                return self._deny(context, PolicyReasonCode.PERMISSION_MISSING, now)
            if rule.expected_resource_type and (
                context.resource_type != rule.expected_resource_type or not context.resource_id
            ):
                return self._deny(context, PolicyReasonCode.REQUIRED_FACT_MISSING, now)
            if rule.requires_resource_owner:
                if not context.resource_owner_id:
                    return self._deny(context, PolicyReasonCode.REQUIRED_FACT_MISSING, now)
                owns_resource = context.principal_id == context.resource_owner_id
                if owns_resource:
                    allowed_owner_permissions = set(
                        rule.owner_permissions + rule.cross_owner_permissions
                    )
                    if not allowed_owner_permissions.intersection(context.permissions):
                        return self._deny(context, PolicyReasonCode.PERMISSION_MISSING, now)
                elif not set(rule.cross_owner_permissions).intersection(context.permissions):
                    return self._deny(context, PolicyReasonCode.RESOURCE_ACCESS_DENIED, now)
            if rule.allowed_resource_statuses:
                if context.resource_status is None:
                    return self._deny(context, PolicyReasonCode.REQUIRED_FACT_MISSING, now)
                if context.resource_status not in rule.allowed_resource_statuses:
                    return self._deny(context, PolicyReasonCode.SCOPE_STATE_INVALID, now)
            if (
                rule.denied_resource_statuses
                and context.resource_status in rule.denied_resource_statuses
            ):
                return self._deny(context, PolicyReasonCode.SCOPE_STATE_INVALID, now)
            if (
                context.action in {"scope.approve", "assessment.approve"}
                and context.resource_owner_id == context.principal_id
            ):
                return self._deny(context, PolicyReasonCode.SEPARATION_OF_DUTIES_VIOLATION, now)
            if rule.requires_assessment:
                if not context.assessment_id or not context.assessment_status:
                    return self._deny(context, PolicyReasonCode.REQUIRED_FACT_MISSING, now)
                if (
                    rule.allowed_assessment_statuses
                    and context.assessment_status not in rule.allowed_assessment_statuses
                ):
                    return self._deny(context, PolicyReasonCode.ASSESSMENT_NOT_ACTIVE, now)
                if context.assessment_status in rule.terminal_assessment_statuses:
                    return self._deny(context, PolicyReasonCode.ASSESSMENT_NOT_ACTIVE, now)
                if context.action in {
                    "assessment.read", "assessment.validate", "assessment.approve",
                    "assessment.cancel", "job.enqueue",
                }:
                    if (
                        context.resource_type != "ASSESSMENT"
                        or context.resource_id != context.assessment_id
                        or not context.assessment_owner_id
                        or context.resource_owner_id != context.assessment_owner_id
                    ):
                        return self._deny(context, PolicyReasonCode.REQUIRED_FACT_MISSING, now)
                if context.action == "job.execute.internal":
                    if context.resource_type != "JOB" or context.resource_id != context.job_id:
                        return self._deny(context, PolicyReasonCode.REQUIRED_FACT_MISSING, now)
            if rule.requires_snapshot:
                if not context.assessment_snapshot_id or not context.scope_snapshot_id:
                    return self._deny(context, PolicyReasonCode.SCOPE_SNAPSHOT_MISSING, now)
                if context.assessment_snapshot_id != context.scope_snapshot_id:
                    return self._deny(context, PolicyReasonCode.SCOPE_SNAPSHOT_MISMATCH, now)
                if not context.assessment_scope_id or not context.snapshot_scope_id:
                    return self._deny(context, PolicyReasonCode.REQUIRED_FACT_MISSING, now)
                if context.assessment_scope_id != context.snapshot_scope_id:
                    return self._deny(context, PolicyReasonCode.SCOPE_SNAPSHOT_MISMATCH, now)
            if rule.internal_job_only:
                if context.job_type not in _INTERNAL_JOB_TYPES:
                    return self._deny(context, PolicyReasonCode.UNSUPPORTED_ACTION, now)
            if context.action == "job.claim":
                if not context.job_id or context.resource_id != context.job_id:
                    return self._deny(context, PolicyReasonCode.REQUIRED_FACT_MISSING, now)
                if context.job_lease_expires_at is not None:
                    if context.job_lease_expires_at.tzinfo is None:
                        return self._deny(
                            context, PolicyReasonCode.POLICY_CONFIGURATION_ERROR, now
                        )
                    if context.job_lease_expires_at.astimezone(timezone.utc) > now:
                        return self._deny(context, PolicyReasonCode.JOB_LEASE_NOT_OWNED, now)
            if context.action == "job.execute.internal":
                if not context.job_id or not context.worker_registry_verified:
                    return self._deny(context, PolicyReasonCode.WORKER_NOT_AUTHORIZED, now)
                if context.job_lease_owner != context.principal_id:
                    return self._deny(context, PolicyReasonCode.JOB_LEASE_NOT_OWNED, now)
                if context.job_lease_expires_at is None:
                    return self._deny(context, PolicyReasonCode.JOB_LEASE_NOT_OWNED, now)
                lease_expiry = context.job_lease_expires_at
                if lease_expiry.tzinfo is None:
                    return self._deny(context, PolicyReasonCode.POLICY_CONFIGURATION_ERROR, now)
                if lease_expiry.astimezone(timezone.utc) <= now:
                    return self._deny(context, PolicyReasonCode.JOB_LEASE_NOT_OWNED, now)
                if (
                    context.job_fencing_token is None
                    or context.presented_fencing_token is None
                    or context.job_fencing_token <= 0
                    or context.job_fencing_token != context.presented_fencing_token
                ):
                    return self._deny(context, PolicyReasonCode.JOB_LEASE_NOT_OWNED, now)
                if context.handler_name not in _INTERNAL_HANDLERS:
                    return self._deny(context, PolicyReasonCode.UNSUPPORTED_ACTION, now)
            return self._allow(context, now)
        except Exception:
            # Never leak exception details into the decision record or caller.
            return self._deny(context, PolicyReasonCode.POLICY_CONFIGURATION_ERROR, now)

    def _allow(self, context: PolicyContext, now: datetime) -> PolicyDecision:
        return PolicyDecision(
            decision_id=str(uuid4()),
            effect=DecisionEffect.ALLOW,
            reason_code=PolicyReasonCode.POLICY_SATISFIED,
            action=getattr(context, "action", "<invalid>"),
            policy_version=POLICY_VERSION,
            policy_hash=self._policy_hash,
            evaluated_at=now,
        )

    def _deny(
        self, context: PolicyContext, reason: PolicyReasonCode, now: datetime
    ) -> PolicyDecision:
        return PolicyDecision(
            decision_id=str(uuid4()),
            effect=DecisionEffect.DENY,
            reason_code=reason,
            action=getattr(context, "action", "<invalid>"),
            policy_version=POLICY_VERSION,
            policy_hash=self._policy_hash,
            evaluated_at=now,
        )


policy_decision_point = PolicyDecisionPoint()
