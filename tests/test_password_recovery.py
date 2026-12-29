from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import select

from app.core.crypto import hash_password, verify_password
from app.models import (
    AuditEvent,
    LoginAttemptCounter,
    Role,
    User,
    UserSession,
)
from app.security.rbac import seed_rbac
from app.services.password_recovery import reset_active_admin_password


def _create_account(session_factory, username: str, role_name: str, status: str = "ACTIVE"):
    with session_factory() as db:
        seed_rbac(db)
        role = db.scalar(select(Role).where(Role.name == role_name))
        assert role is not None
        user = User(
            username=username,
            email=f"{username}@example.test",
            password_hash=hash_password("old-password-value-000"),
            role_id=role.id,
            status=status,
        )
        db.add(user)
        db.flush()
        if role_name == "ADMIN" and status == "ACTIVE":
            db.add_all([
                UserSession(
                    user_id=user.id,
                    token_hash=("a" * 63) + "1",
                    csrf_token_hash=("b" * 63) + "1",
                    expires_at=datetime.now(UTC) + timedelta(hours=1),
                ),
                UserSession(
                    user_id=user.id,
                    token_hash=("a" * 63) + "2",
                    csrf_token_hash=("b" * 63) + "2",
                    expires_at=datetime.now(UTC) + timedelta(hours=1),
                ),
            ])
        db.add(LoginAttemptCounter(
            key_hash=("c" * 63) + "1",
            bucket_type="PAIR",
            failed_attempts=3,
            blocked_until=datetime.now(UTC) + timedelta(minutes=10),
            last_attempt_at=datetime.now(UTC),
        ))
        db.commit()
        return user.id


def test_reset_active_admin_hashes_password_revokes_sessions_and_audits(session_factory):
    user_id = _create_account(session_factory, "resetadmin", "ADMIN")
    replacement_value = "new-secure-admin-password-2026"

    with session_factory() as db:
        revoked_count = reset_active_admin_password(db, "resetadmin", replacement_value)
        db.commit()

    assert revoked_count == 2
    with session_factory() as db:
        user = db.get(User, user_id)
        assert user is not None
        assert user.password_hash != replacement_value
        assert user.password_hash.startswith("$argon2id$")
        assert verify_password(replacement_value, user.password_hash)
        sessions = db.scalars(select(UserSession).where(UserSession.user_id == user_id)).all()
        assert len(sessions) == 2
        assert all(item.revoked_at is not None for item in sessions)
        event = db.scalar(select(AuditEvent).where(AuditEvent.action == "AUTH_PASSWORD_RESET"))
        assert event is not None
        assert event.actor_type == "SYSTEM"
        assert event.result == "SUCCESS"
        assert event.resource_id == user_id
        serialized = str(event.metadata_json)
        assert "local_cli_break_glass" in serialized
        assert "sessions_revoked" in serialized
        assert replacement_value not in serialized
        assert user.password_hash not in serialized
        counters = db.scalars(select(LoginAttemptCounter)).all()
        assert len(counters) == 1
        assert counters[0].failed_attempts == 3
        assert counters[0].blocked_until is not None


@pytest.mark.parametrize(
    ("username", "role_name", "status"),
    [
        ("notadmin", "ANALYST", "ACTIVE"),
        ("disabledadmin", "ADMIN", "DISABLED"),
    ],
)
def test_reset_rejects_non_admin_or_disabled_accounts(
    session_factory, username, role_name, status
):
    _create_account(session_factory, username, role_name, status)
    with session_factory() as db:
        with pytest.raises(ValueError, match="No ACTIVE ADMIN"):
            reset_active_admin_password(db, username, "new-secure-admin-password-2026")
        db.rollback()
    with session_factory() as db:
        event = db.scalar(
            select(AuditEvent).where(AuditEvent.action == "AUTH_PASSWORD_RESET")
        )
        assert event is None


def test_reset_rejects_missing_account(session_factory):
    with session_factory() as db:
        with pytest.raises(ValueError, match="No ACTIVE ADMIN"):
            reset_active_admin_password(db, "missingadmin", "new-secure-admin-password-2026")
        db.rollback()


def test_reset_rejects_short_password(session_factory):
    _create_account(session_factory, "shortpassadmin", "ADMIN")
    with session_factory() as db:
        with pytest.raises(ValueError, match="at least 14"):
            reset_active_admin_password(db, "shortpassadmin", "too-short")
        db.rollback()


def test_reset_changes_roll_back_atomically_on_failure(session_factory):
    user_id = _create_account(session_factory, "rollbackadmin", "ADMIN")
    with session_factory() as db:
        original_user = db.get(User, user_id)
        assert original_user is not None
        original_hash = original_user.password_hash

    with session_factory() as db:
        with pytest.raises(RuntimeError, match="force rollback"):
            with db.begin():
                reset_active_admin_password(
                    db, "rollbackadmin", "new-secure-admin-password-2026"
                )
                raise RuntimeError("force rollback")

    with session_factory() as db:
        user = db.get(User, user_id)
        assert user is not None and user.password_hash == original_hash
        sessions = db.scalars(select(UserSession).where(UserSession.user_id == user_id)).all()
        assert len(sessions) == 2
        assert all(item.revoked_at is None for item in sessions)
        event = db.scalar(
            select(AuditEvent).where(AuditEvent.action == "AUTH_PASSWORD_RESET")
        )
        assert event is None
