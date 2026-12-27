from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from typing import Any
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from app.models import Scope, ScopeSnapshot, ScopeSnapshotTarget, ScopeTarget, utcnow
from app.security.scope import (
    TargetValidationError,
    canonicalize_target,
    normalize_constraints,
    parse_requested_target,
    target_matches,
)


class ScopeBusinessError(Exception):
    def __init__(self, code: str, message: str, status_code: int = 400) -> None:
        self.code = code
        self.message = message
        self.status_code = status_code
        super().__init__(message)


def create_scope(
    db: Session,
    *,
    owner_id: UUID,
    name: str,
    description: str | None,
    targets: list[dict[str, Any]],
    valid_from: datetime | None,
    valid_until: datetime | None,
) -> Scope:
    if valid_from and valid_until and valid_from >= valid_until:
        raise ScopeBusinessError("INVALID_VALIDITY_WINDOW",
            "valid_from must be earlier than valid_until")
    if not targets:
        raise ScopeBusinessError("SCOPE_REQUIRES_TARGETS", "At least one target is required")

    scope = Scope(
        owner_id=owner_id,
        name=name.strip(),
        description=description,
        status="DRAFT",
        version=1,
        valid_from=valid_from,
        valid_until=valid_until,
    )
    db.add(scope)
    db.flush()

    seen: set[str] = set()
    for target_data in targets:
        raw_target = target_data["target"]
        target_type = target_data["target_type"]
        constraints = target_data.get("constraints", {}) or {}
        try:
            constraints = normalize_constraints(target_type, constraints)
            canonical = canonicalize_target(raw_target, target_type, constraints)
        except TargetValidationError as exc:
            raise ScopeBusinessError("INVALID_SCOPE_TARGET", str(exc)) from exc
        uniqueness_key = canonical.canonical
        if uniqueness_key in seen:
            raise ScopeBusinessError("DUPLICATE_SCOPE_TARGET",
                f"Duplicate target: {canonical.canonical}")
        seen.add(uniqueness_key)
        db.add(
            ScopeTarget(
                scope_id=scope.id,
                target=raw_target,
                canonical_target=canonical.canonical,
                target_type=target_type,
                constraints_json=constraints,
            )
        )

    db.flush()
    return db.scalar(
        select(Scope).options(selectinload(Scope.targets)).where(Scope.id == scope.id)
    ) or scope


def validate_scope(scope: Scope) -> list[dict[str, str]]:
    errors: list[dict[str, str]] = []
    now = datetime.now(UTC)
    if scope.status == "REVOKED":
        errors.append({"code": "SCOPE_REVOKED", "message": "Scope has been revoked"})
    if scope.valid_from and _as_utc(scope.valid_from) > now:
        errors.append({"code": "SCOPE_NOT_YET_VALID",
            "message": "Scope validity window has not started"})
    if scope.valid_until and _as_utc(scope.valid_until) <= now:
        errors.append({"code": "SCOPE_EXPIRED", "message": "Scope validity window has expired"})
    if not scope.targets:
        errors.append({"code": "SCOPE_HAS_NO_TARGETS", "message": "Scope has no targets"})

    for row in scope.targets:
        try:
            canonical = canonicalize_target(row.target, row.target_type, row.constraints_json)
        except TargetValidationError as exc:
            errors.append({"code": "INVALID_TARGET", "message": f"{row.target}: {exc}"})
            continue
        if canonical.canonical != row.canonical_target:
            errors.append(
                {
                    "code": "CANONICAL_TARGET_MISMATCH",
                    "message": f"Stored canonical target differs for {row.target}",
                }
            )
    return errors


def activate_scope(db: Session, scope: Scope, *, approved_by: UUID) -> ScopeSnapshot:
    if scope.owner_id == approved_by:
        raise ScopeBusinessError(
            "SCOPE_SELF_APPROVAL_NOT_ALLOWED",
            "The scope creator cannot approve their own scope",
            403,
        )
    if scope.status == "REVOKED":
        raise ScopeBusinessError("SCOPE_REVOKED", "A revoked scope cannot be activated", 409)
    if scope.status == "ACTIVE":
        raise ScopeBusinessError("SCOPE_ALREADY_ACTIVE", "Scope is already active", 409)
    errors = validate_scope(scope)
    if errors:
        raise ScopeBusinessError("SCOPE_VALIDATION_FAILED", "Scope validation failed", 422)

    target_payload = [
        {
            "target": item.target,
            "canonical_target": item.canonical_target,
            "target_type": item.target_type,
            "constraints": item.constraints_json,
        }
        for item in sorted(scope.targets, key=lambda item: (item.target_type,
            item.canonical_target))
    ]
    snapshot_body: dict[str, Any] = {
        "scope_id": str(scope.id),
        "scope_version": scope.version,
        "policy_version": "policy-v1",
        "valid_from": scope.valid_from.isoformat() if scope.valid_from else None,
        "valid_until": scope.valid_until.isoformat() if scope.valid_until else None,
        "targets": target_payload,
    }
    serialized = json.dumps(snapshot_body, sort_keys=True, separators=(",", ":"),
        ensure_ascii=False)
    digest = hashlib.sha256(serialized.encode("utf-8")).hexdigest()
    now = datetime.now(UTC)

    snapshot = ScopeSnapshot(
        scope_id=scope.id,
        scope_version=scope.version,
        policy_version="policy-v1",
        snapshot_hash=digest,
        snapshot_json=snapshot_body,
        approved_by=approved_by,
        approved_at=now,
    )
    db.add(snapshot)
    db.flush()
    for item in target_payload:
        db.add(
            ScopeSnapshotTarget(
                snapshot_id=snapshot.id,
                target=item["target"],
                canonical_target=item["canonical_target"],
                target_type=item["target_type"],
                constraints_json=item["constraints"],
            )
        )
    scope.status = "ACTIVE"
    scope.updated_at = now
    db.add(scope)
    db.flush()
    return snapshot


def revoke_scope(scope: Scope) -> None:
    if scope.status == "REVOKED":
        raise ScopeBusinessError("SCOPE_ALREADY_REVOKED", "Scope is already revoked", 409)
    scope.status = "REVOKED"
    scope.updated_at = utcnow()


def check_target_membership(scope: Scope, requested_value: str) -> tuple[bool, list[str]]:
    now = datetime.now(UTC)
    if scope.status != "ACTIVE":
        return False, ["SCOPE_NOT_ACTIVE"]
    if scope.valid_from and _as_utc(scope.valid_from) > now:
        return False, ["SCOPE_NOT_YET_VALID"]
    if scope.valid_until and _as_utc(scope.valid_until) <= now:
        return False, ["SCOPE_EXPIRED"]
    try:
        requested = parse_requested_target(requested_value)
    except TargetValidationError as exc:
        return False, [f"INVALID_REQUESTED_TARGET: {exc}"]

    reasons: list[str] = []
    for row in scope.targets:
        try:
            declared = canonicalize_target(row.target, row.target_type, row.constraints_json)
        except TargetValidationError:
            continue
        if target_matches(declared, row.constraints_json, requested):
            reasons.append(f"MATCHED_{row.target_type}:{declared.canonical}")
    return bool(reasons), reasons


def _as_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)
