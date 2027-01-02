from __future__ import annotations

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.core.crypto import hash_password
from app.models import Role, User, UserSession, utcnow
from app.services.audit import record_audit_event


def reset_active_admin_password(session: Session, username: str, password: str) -> int:
    """Reset an existing ACTIVE ADMIN password within the caller's transaction.

    The caller owns commit/rollback and must independently enforce the trusted
    local break-glass execution boundary before invoking this service.
    """
    if len(password) < 14:
        raise ValueError("Password must contain at least 14 characters.")

    user = session.scalar(
        select(User).join(User.role).where(
            User.username == username,
            Role.name == "ADMIN",
            User.status == "ACTIVE",
        )
    )
    if user is None:
        raise ValueError("No ACTIVE ADMIN account matches that username; no changes were made.")

    now = utcnow()
    user.password_hash = hash_password(password)
    user.updated_at = now
    revoked = session.execute(
        update(UserSession)
        .where(UserSession.user_id == user.id, UserSession.revoked_at.is_(None))
        .values(revoked_at=now)
    )
    revoked_count = revoked.rowcount or 0

    record_audit_event(
        session,
        action="AUTH_PASSWORD_RESET",
        result="SUCCESS",
        actor_type="SYSTEM",
        resource_type="USER",
        resource_id=user.id,
        metadata={
            "method": "local_cli_break_glass",
            "sessions_revoked": revoked_count,
        },
    )
    session.flush()
    return revoked_count
