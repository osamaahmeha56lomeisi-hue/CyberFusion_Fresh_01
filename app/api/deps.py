from __future__ import annotations

import hmac
from dataclasses import dataclass
from datetime import datetime, timezone

from fastapi import Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session, joinedload, selectinload

from app.core.crypto import token_hash
from app.db.session import get_db
from app.models import Role, User, UserSession
from app.security.policy import PolicyContext
from app.services.audit import record_audit_event
from app.services.policy import evaluate_and_record_policy


@dataclass(frozen=True, slots=True)
class Principal:
    user: User
    session: UserSession
    permissions: frozenset[str]


def get_principal(request: Request, db: Session = Depends(get_db)) -> Principal:
    settings = request.app.state.settings
    raw_token = request.cookies.get(settings.session_cookie_name)
    if not raw_token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="Authentication required"
        )

    now = datetime.now(timezone.utc)
    session_row = db.scalar(
        select(UserSession)
        .options(joinedload(UserSession.user).joinedload(User.role).selectinload(Role.permissions))
        .where(
            UserSession.token_hash == token_hash(raw_token),
            UserSession.revoked_at.is_(None),
            UserSession.expires_at > now,
        )
    )
    if session_row is None or session_row.user.status != "ACTIVE":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Session is invalid or expired",
        )

    permission_keys = frozenset(permission.key for permission in session_row.user.role.permissions)
    return Principal(session=session_row, user=session_row.user, permissions=permission_keys)


def require_permissions(*required: str, policy_action: str | None = None):
    def dependency(
        request: Request,
        principal: Principal = Depends(get_principal),
        db: Session = Depends(get_db),
    ) -> Principal:
        missing = set(required) - set(principal.permissions)
        if missing:
            if policy_action is not None:
                evaluate_and_record_policy(
                    db,
                    PolicyContext(
                        action=policy_action,
                        principal_type="USER",
                        principal_id=str(principal.user.id),
                        principal_active=principal.user.status == "ACTIVE",
                        permissions=principal.permissions,
                        request_id=getattr(request.state, "request_id", None),
                    ),
                )
            else:
                record_audit_event(
                    db,
                    action="AUTHZ_PERMISSION_DENIED",
                    result="DENIED",
                    actor_type="USER",
                    actor_user_id=principal.user.id,
                    ip_address=request.client.host if request.client else None,
                    request_id=getattr(request.state, "request_id", None),
                    metadata={"required_permissions": sorted(required)},
                )
            db.commit()
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN, detail="Insufficient permissions"
            )
        return principal

    return dependency


def require_any_permissions(*accepted: str, policy_action: str | None = None):
    def dependency(
        request: Request,
        principal: Principal = Depends(get_principal),
        db: Session = Depends(get_db),
    ) -> Principal:
        if not set(accepted).intersection(principal.permissions):
            if policy_action is not None:
                evaluate_and_record_policy(
                    db,
                    PolicyContext(
                        action=policy_action,
                        principal_type="USER",
                        principal_id=str(principal.user.id),
                        principal_active=principal.user.status == "ACTIVE",
                        permissions=principal.permissions,
                        request_id=getattr(request.state, "request_id", None),
                    ),
                )
            else:
                record_audit_event(
                    db,
                    action="AUTHZ_PERMISSION_DENIED",
                    result="DENIED",
                    actor_type="USER",
                    actor_user_id=principal.user.id,
                    ip_address=request.client.host if request.client else None,
                    request_id=getattr(request.state, "request_id", None),
                    metadata={"one_of_permissions": sorted(accepted)},
                )
            db.commit()
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN, detail="Insufficient permissions"
            )
        return principal

    return dependency


def require_csrf(
    request: Request,
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
) -> Principal:
    settings = request.app.state.settings
    supplied = request.headers.get(settings.csrf_header_name, "")
    supplied_hash = token_hash(supplied) if supplied else ""
    if not supplied_hash or not hmac.compare_digest(
        supplied_hash, principal.session.csrf_token_hash
    ):
        record_audit_event(
            db,
            action="CSRF_VALIDATION_FAILED",
            result="DENIED",
            actor_type="USER",
            actor_user_id=principal.user.id,
            ip_address=request.client.host if request.client else None,
            request_id=getattr(request.state, "request_id", None),
        )
        db.commit()
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="CSRF validation failed")
    return principal


def can_read_scope(principal: Principal, owner_id: object) -> bool:
    if "scope:read:any" in principal.permissions:
        return True
    return "scope:read:own" in principal.permissions and principal.user.id == owner_id


def can_validate_scope(principal: Principal, owner_id: object) -> bool:
    if "scope:approve:any" in principal.permissions:
        return True
    return "scope:validate:own" in principal.permissions and principal.user.id == owner_id
