from __future__ import annotations

import hashlib
import hmac
import json
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import selectinload, Session

from app.models import Assessment, AssessmentConfig, Scope, ScopeSnapshot
from app.security.policy import POLICY_VERSION
from app.services.scopes import validate_scope


PLANNER_VERSION = "cyberfusion-planner/5.2.2"


class AssessmentBusinessError(Exception):
    def __init__(self, code: str, message: str, status_code: int = 409) -> None:
        self.code = code
        self.message = message
        self.status_code = status_code
        super().__init__(message)


def load_scope_with_targets(db: Session, scope_id: UUID) -> Scope | None:
    return db.scalar(
        select(Scope).options(selectinload(Scope.targets)).where(Scope.id == scope_id)
    )


def get_latest_snapshot(db: Session, scope_id: UUID) -> ScopeSnapshot | None:
    return db.scalar(
        select(ScopeSnapshot)
        .where(ScopeSnapshot.scope_id == scope_id)
        .order_by(ScopeSnapshot.scope_version.desc(), ScopeSnapshot.approved_at.desc())
        .limit(1)
    )


def verify_snapshot(scope: Scope, snapshot: ScopeSnapshot | None) -> tuple[bool, list[dict[str,
    str]]]:
    errors: list[dict[str, str]] = []
    if snapshot is None:
        return False, [{"code": "SCOPE_SNAPSHOT_MISSING",
            "message": "No approved scope snapshot exists"}]
    if snapshot.scope_id != scope.id or snapshot.scope_version != scope.version:
        errors.append({"code": "SCOPE_SNAPSHOT_MISMATCH",
            "message": "Snapshot does not match the current scope version"})
    canonical = json.dumps(
        snapshot.snapshot_json,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    calculated = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    if not hmac.compare_digest(calculated, snapshot.snapshot_hash):
        errors.append({"code": "SCOPE_SNAPSHOT_HASH_MISMATCH",
            "message": "Snapshot hash does not match its stored content"})
    if scope.status != "ACTIVE":
        errors.append({"code": "SCOPE_NOT_ACTIVE", "message": "The referenced scope is not active"})
    errors.extend(validate_scope(scope))
    return not errors, errors


def create_assessment(
    db: Session,
    *,
    scope: Scope,
    snapshot: ScopeSnapshot,
    created_by: UUID,
    objective: str,
) -> Assessment:
    assessment = Assessment(
        scope_id=scope.id,
        scope_snapshot_id=snapshot.id,
        created_by=created_by,
        objective=objective.strip(),
        status="DRAFT",
        version=1,
    )
    db.add(assessment)
    db.flush()
    db.add(
        AssessmentConfig(
            assessment_id=assessment.id,
            planner_version=PLANNER_VERSION,
            policy_version=POLICY_VERSION,
            configuration_json={
                "workflow": "AUTHORIZED_SECURITY_ASSESSMENT",
                "execution_enabled": False,
                "allowed_job_types": ["INTERNAL_NOOP"],
            },
        )
    )
    db.flush()
    return assessment


def validate_assessment_record(
    db: Session, assessment: Assessment
) -> tuple[bool, list[dict[str, str]], bool]:
    scope = load_scope_with_targets(db, assessment.scope_id)
    snapshot = db.get(ScopeSnapshot,
        assessment.scope_snapshot_id) if assessment.scope_snapshot_id else None
    if scope is None:
        return False, [{"code": "SCOPE_NOT_FOUND",
            "message": "Assessment scope no longer exists"}], False
    valid_snapshot, errors = verify_snapshot(scope, snapshot)
    return valid_snapshot, errors, valid_snapshot

