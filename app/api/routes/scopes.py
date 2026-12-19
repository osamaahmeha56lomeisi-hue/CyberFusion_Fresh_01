from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from app.api.deps import Principal, require_any_permissions, require_csrf, require_permissions
from app.db.session import get_db
from app.models import Scope
from app.schemas.scopes import (
    ScopeActivationResponse,
    ScopeCreate,
    ScopeMembershipRequest,
    ScopeMembershipResponse,
    ScopeRead,
    ScopeValidationResponse,
)
from app.security.policy import DecisionEffect, PolicyContext, PolicyReasonCode
from app.services.audit import record_audit_event
from app.services.policy import enforce_policy_or_raise, evaluate_and_record_policy
from app.services.scopes import (
    ScopeBusinessError,
    activate_scope,
    check_target_membership,
    create_scope,
    revoke_scope,
    validate_scope,
)

router = APIRouter(prefix="/api/v1/scopes", tags=["scopes"])


def _load_scope(db: Session, scope_id: UUID) -> Scope:
    scope = db.scalar(
        select(Scope).options(selectinload(Scope.targets)).where(Scope.id == scope_id)
    )
    if scope is None:
        raise HTTPException(status_code=404, detail="Scope not found")
    return scope


def _load_scope_for_update(db: Session, scope_id: UUID) -> Scope:
    """Lock a scope row while performing an approval or revocation transition."""
    scope = db.scalar(
        select(Scope)
        .options(selectinload(Scope.targets))
        .where(Scope.id == scope_id)
        .with_for_update()
    )
    if scope is None:
        raise HTTPException(status_code=404, detail="Scope not found")
    return scope


def _scope_policy_context(
    action: str,
    principal: Principal,
    request: Request,
    scope: Scope | None = None,
) -> PolicyContext:
    return PolicyContext(
        action=action,
        principal_type="USER",
        principal_id=str(principal.user.id),
        principal_active=principal.user.status == "ACTIVE",
        permissions=principal.permissions,
        resource_type="SCOPE" if scope is not None else None,
        resource_id=str(scope.id) if scope is not None else None,
        resource_owner_id=str(scope.owner_id) if scope is not None else None,
        resource_status=scope.status if scope is not None else None,
        request_id=getattr(request.state, "request_id", None),
    )


def _require_scope_policy(
    *,
    db: Session,
    context: PolicyContext,
    conceal_resource: bool = False,
    denial_status_code: int = 403,
) -> None:
    enforce_policy_or_raise(
        db,
        context,
        conceal_resource=conceal_resource,
        deny_status_code=denial_status_code,
        external_detail="Scope not found" if conceal_resource else "Policy denied",
    )


def _ensure_read_access(
    principal: Principal,
    scope: Scope,
    *,
    db: Session,
    request: Request,
    action: str = "scope.read",
) -> None:
    _require_scope_policy(
        db=db,
        context=_scope_policy_context(action, principal, request, scope),
        conceal_resource=True,
    )


def _ensure_validation_access(
    principal: Principal, scope: Scope, *, db: Session, request: Request
) -> None:
    _require_scope_policy(
        db=db,
        context=_scope_policy_context("scope.validate", principal, request, scope),
        conceal_resource=True,
    )


@router.post("", response_model=ScopeRead, status_code=status.HTTP_201_CREATED)
def create_scope_route(
    payload: ScopeCreate,
    request: Request,
    principal: Principal = Depends(
        require_permissions("scope:create", policy_action="scope.create")
    ),
    _csrf: Principal = Depends(require_csrf),
    db: Session = Depends(get_db),
) -> ScopeRead:
    policy_context = _scope_policy_context("scope.create", principal, request)
    _require_scope_policy(db=db, context=policy_context)
    try:
        scope = create_scope(
            db,
            owner_id=principal.user.id,
            name=payload.name,
            description=payload.description,
            targets=[target.model_dump() for target in payload.targets],
            valid_from=payload.valid_from,
            valid_until=payload.valid_until,
        )
    except ScopeBusinessError as exc:
        db.rollback()
        # The authorization decision remains meaningful even when business validation
        # rejects the request; persist it in a fresh transaction with the rejection.
        evaluate_and_record_policy(db, policy_context)
        record_audit_event(
            db,
            action="SCOPE_CREATION_REJECTED",
            result="FAILED",
            actor_type="USER",
            actor_user_id=principal.user.id,
            ip_address=request.client.host if request.client else None,
            request_id=getattr(request.state, "request_id", None),
            metadata={"reason_code": exc.code},
        )
        db.commit()
        raise
    record_audit_event(
        db,
        action="SCOPE_CREATED",
        result="SUCCESS",
        actor_type="USER",
        actor_user_id=principal.user.id,
        ip_address=request.client.host if request.client else None,
        resource_type="SCOPE",
        resource_id=scope.id,
        request_id=getattr(request.state, "request_id", None),
        metadata={"target_count": len(scope.targets), "scope_version": scope.version},
    )
    db.commit()
    db.refresh(scope)
    return ScopeRead.model_validate(scope)


@router.get("", response_model=list[ScopeRead])
def list_scopes(
    request: Request,
    principal: Principal = Depends(
        require_any_permissions("scope:read:own", "scope:read:any", policy_action="scope.list")
    ),
    db: Session = Depends(get_db),
) -> list[ScopeRead]:
    _require_scope_policy(
        db=db, context=_scope_policy_context("scope.list", principal, request)
    )
    query = select(Scope).options(selectinload(Scope.targets)).order_by(Scope.created_at.desc())
    if "scope:read:any" not in principal.permissions:
        query = query.where(Scope.owner_id == principal.user.id)
    scopes = db.scalars(query).all()
    record_audit_event(
        db,
        action="SCOPE_LIST_READ",
        result="SUCCESS",
        actor_type="USER",
        actor_user_id=principal.user.id,
        ip_address=request.client.host if request.client else None,
        request_id=getattr(request.state, "request_id", None),
        metadata={"result_count": len(scopes)},
    )
    db.commit()
    return [ScopeRead.model_validate(scope) for scope in scopes]


@router.get("/{scope_id}", response_model=ScopeRead)
def get_scope(
    scope_id: UUID,
    request: Request,
    principal: Principal = Depends(
        require_any_permissions("scope:read:own", "scope:read:any", policy_action="scope.read")
    ),
    db: Session = Depends(get_db),
) -> ScopeRead:
    scope = _load_scope(db, scope_id)
    _ensure_read_access(principal, scope, db=db, request=request)
    record_audit_event(
        db,
        action="SCOPE_READ",
        result="SUCCESS",
        actor_type="USER",
        actor_user_id=principal.user.id,
        ip_address=request.client.host if request.client else None,
        request_id=getattr(request.state, "request_id", None),
        resource_type="SCOPE",
        resource_id=scope.id,
    )
    db.commit()
    return ScopeRead.model_validate(scope)


@router.post("/{scope_id}/validate", response_model=ScopeValidationResponse)
def validate_scope_route(
    scope_id: UUID,
    request: Request,
    principal: Principal = Depends(
        require_any_permissions(
            "scope:validate:own", "scope:approve:any", policy_action="scope.validate"
        )
    ),
    _csrf: Principal = Depends(require_csrf),
    db: Session = Depends(get_db),
) -> ScopeValidationResponse:
    scope = _load_scope(db, scope_id)
    _ensure_validation_access(principal, scope, db=db, request=request)
    errors = validate_scope(scope)
    record_audit_event(
        db,
        action="SCOPE_VALIDATED",
        result="SUCCESS" if not errors else "DENIED",
        actor_type="USER",
        actor_user_id=principal.user.id,
        ip_address=request.client.host if request.client else None,
        resource_type="SCOPE",
        resource_id=scope.id,
        request_id=getattr(request.state, "request_id", None),
        metadata={"error_count": len(errors)},
    )
    db.commit()
    return ScopeValidationResponse(scope_id=scope.id, valid=not errors, errors=errors)


@router.post("/{scope_id}/activate", response_model=ScopeActivationResponse)
def activate_scope_route(
    scope_id: UUID,
    request: Request,
    principal: Principal = Depends(
        require_permissions("scope:approve:any", policy_action="scope.approve")
    ),
    _csrf: Principal = Depends(require_csrf),
    db: Session = Depends(get_db),
) -> ScopeActivationResponse:
    scope = _load_scope_for_update(db, scope_id)
    policy_decision = evaluate_and_record_policy(
        db, _scope_policy_context("scope.approve", principal, request, scope)
    )
    if policy_decision.effect is DecisionEffect.DENY:
        record_audit_event(
            db,
            action="SCOPE_ACTIVATION_DENIED",
            result="DENIED",
            actor_type="USER",
            actor_user_id=principal.user.id,
            ip_address=request.client.host if request.client else None,
            request_id=getattr(request.state, "request_id", None),
            resource_type="SCOPE",
            resource_id=scope.id,
            metadata={"reason": policy_decision.reason_code.value},
        )
        db.commit()
        if policy_decision.reason_code is PolicyReasonCode.SEPARATION_OF_DUTIES_VIOLATION:
            raise ScopeBusinessError(
                "SCOPE_SELF_APPROVAL_NOT_ALLOWED",
                "The scope creator cannot approve their own scope",
                403,
            )
        if policy_decision.reason_code is PolicyReasonCode.SCOPE_STATE_INVALID:
            code = "SCOPE_ALREADY_ACTIVE" if scope.status == "ACTIVE" else "SCOPE_REVOKED"
            message = (
                "Scope is already active"
                if scope.status == "ACTIVE"
                else "Scope cannot be activated"
            )
            raise ScopeBusinessError(code, message, 409)
        raise HTTPException(status_code=403, detail="Policy denied")
    try:
        snapshot = activate_scope(db, scope, approved_by=principal.user.id)
    except ScopeBusinessError as exc:
        # activate_scope validates before changing rows, so the PDP decision can
        # remain in this transaction alongside the business-level rejection.
        record_audit_event(
            db,
            action="SCOPE_ACTIVATION_DENIED",
            result="DENIED",
            actor_type="USER",
            actor_user_id=principal.user.id,
            ip_address=request.client.host if request.client else None,
            request_id=getattr(request.state, "request_id", None),
            resource_type="SCOPE",
            resource_id=scope.id,
            metadata={"reason": exc.code},
        )
        db.commit()
        raise
    record_audit_event(
        db,
        action="SCOPE_ACTIVATED",
        result="SUCCESS",
        actor_type="USER",
        actor_user_id=principal.user.id,
        ip_address=request.client.host if request.client else None,
        resource_type="SCOPE",
        resource_id=scope.id,
        request_id=getattr(request.state, "request_id", None),
        metadata={"snapshot_id": str(snapshot.id), "snapshot_hash": snapshot.snapshot_hash},
    )
    db.commit()
    return ScopeActivationResponse(
        scope_id=scope.id,
        status=scope.status,
        snapshot_id=snapshot.id,
        snapshot_hash=snapshot.snapshot_hash,
        policy_version=snapshot.policy_version,
    )


@router.post("/{scope_id}/revoke")
def revoke_scope_route(
    scope_id: UUID,
    request: Request,
    principal: Principal = Depends(
        require_permissions("scope:revoke:any", policy_action="scope.revoke")
    ),
    _csrf: Principal = Depends(require_csrf),
    db: Session = Depends(get_db),
) -> dict[str, str]:
    scope = _load_scope_for_update(db, scope_id)
    policy_decision = evaluate_and_record_policy(
        db, _scope_policy_context("scope.revoke", principal, request, scope)
    )
    if policy_decision.effect is DecisionEffect.DENY:
        db.commit()
        if policy_decision.reason_code is PolicyReasonCode.SCOPE_STATE_INVALID:
            raise ScopeBusinessError("SCOPE_ALREADY_REVOKED", "Scope is already revoked", 409)
        raise HTTPException(status_code=403, detail="Policy denied")
    try:
        revoke_scope(scope)
    except ScopeBusinessError as exc:
        record_audit_event(
            db,
            action="SCOPE_REVOCATION_DENIED",
            result="DENIED",
            actor_type="USER",
            actor_user_id=principal.user.id,
            ip_address=request.client.host if request.client else None,
            request_id=getattr(request.state, "request_id", None),
            resource_type="SCOPE",
            resource_id=scope.id,
            metadata={"reason": exc.code},
        )
        db.commit()
        raise
    record_audit_event(
        db,
        action="SCOPE_REVOKED",
        result="SUCCESS",
        actor_type="USER",
        actor_user_id=principal.user.id,
        ip_address=request.client.host if request.client else None,
        resource_type="SCOPE",
        resource_id=scope.id,
        request_id=getattr(request.state, "request_id", None),
    )
    db.commit()
    return {"scope_id": str(scope.id), "status": scope.status}


@router.post("/{scope_id}/check-target", response_model=ScopeMembershipResponse)
def check_scope_membership(
    scope_id: UUID,
    payload: ScopeMembershipRequest,
    request: Request,
    principal: Principal = Depends(
        require_any_permissions(
            "scope:read:own", "scope:read:any", policy_action="scope.target.check"
        )
    ),
    _csrf: Principal = Depends(require_csrf),
    db: Session = Depends(get_db),
) -> ScopeMembershipResponse:
    scope = _load_scope(db, scope_id)
    _ensure_read_access(
        principal, scope, db=db, request=request, action="scope.target.check"
    )
    allowed, reasons = check_target_membership(scope, payload.target)
    record_audit_event(
        db,
        action="SCOPE_MEMBERSHIP_CHECKED",
        result="SUCCESS" if allowed else "DENIED",
        actor_type="USER",
        actor_user_id=principal.user.id,
        ip_address=request.client.host if request.client else None,
        request_id=getattr(request.state, "request_id", None),
        resource_type="SCOPE",
        resource_id=scope.id,
        metadata={"requested_target": payload.target, "allowed_by_logical_scope": allowed},
    )
    db.commit()
    return ScopeMembershipResponse(
        scope_id=scope.id,
        requested_target=payload.target,
        allowed_by_logical_scope=allowed and scope.status == "ACTIVE",
        reasons=reasons if allowed else ["NO_SCOPE_MATCH"],
    )
