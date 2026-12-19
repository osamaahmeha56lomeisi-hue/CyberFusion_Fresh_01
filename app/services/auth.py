from __future__ import annotations

import hashlib
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session, joinedload, selectinload

from app.core.config import Settings
from app.core.crypto import (
    hash_password,
    new_csrf_token,
    new_session_token,
    password_hash_needs_rehash,
    token_hash,
    verify_password,
)
from app.models import LoginAttemptCounter, Role, User, UserSession


@dataclass(frozen=True, slots=True)
class LoginResult:
    user: User
    session: UserSession
    raw_session_token: str
    raw_csrf_token: str


def authenticate_and_create_session(
    db: Session,
    *,
    username: str,
    password: str,
    settings: Settings,
    user_agent: str | None = None,
) -> LoginResult | None:
    normalized_username = username.strip().lower()
    user = db.scalar(
        select(User)
        .options(joinedload(User.role).selectinload(Role.permissions))
        .where(User.username == normalized_username)
    )
    stored_hash = user.password_hash if user else None
    valid_password = verify_password(password, stored_hash)
    if user is None or not valid_password or user.status != "ACTIVE":
        return None

    if password_hash_needs_rehash(user.password_hash):
        user.password_hash = hash_password(password)

    now = datetime.now(timezone.utc)
    raw_session_token = new_session_token()
    raw_csrf_token = new_csrf_token()
    session_row = UserSession(
        user_id=user.id,
        token_hash=token_hash(raw_session_token),
        csrf_token_hash=token_hash(raw_csrf_token),
        created_at=now,
        expires_at=now + timedelta(minutes=settings.session_ttl_minutes),
        user_agent=(user_agent[:512] if user_agent else None),
    )
    user.last_login_at = now
    db.add(session_row)
    db.flush()
    return LoginResult(user, session_row, raw_session_token, raw_csrf_token)


def revoke_session(db: Session, session_row: UserSession) -> None:
    session_row.revoked_at = datetime.now(timezone.utc)
    db.add(session_row)


# Persisted throttling buckets: no Redis dependency is required by the MVP.


def _login_bucket_key(bucket_type: str, subject: str) -> str:
    raw = f"{bucket_type}:{subject.strip().lower()}".encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def login_retry_after_seconds(db: Session, *, client_ip: str, username: str) -> int | None:
    now = datetime.now(timezone.utc)
    pair_key = _login_bucket_key("PAIR", f"{client_ip}|{username}")
    ip_key = _login_bucket_key("IP", client_ip)
    rows = db.scalars(
        select(LoginAttemptCounter).where(LoginAttemptCounter.key_hash.in_([pair_key, ip_key]))
    ).all()
    retry_values: list[int] = []
    for row in rows:
        if row.blocked_until is not None:
            blocked_until = row.blocked_until
            if blocked_until.tzinfo is None:
                blocked_until = blocked_until.replace(tzinfo=timezone.utc)
            if blocked_until > now:
                retry_values.append(max(1, int((blocked_until - now).total_seconds())))
    return max(retry_values) if retry_values else None


def record_failed_login(db: Session, *, client_ip: str, username: str) -> None:
    now = datetime.now(timezone.utc)
    buckets = [
        ("PAIR", f"{client_ip}|{username}", 5),
        ("IP", client_ip, 20),
    ]
    for bucket_type, subject, threshold in buckets:
        key = _login_bucket_key(bucket_type, subject)
        row = db.scalar(select(LoginAttemptCounter).where(LoginAttemptCounter.key_hash == key))
        if row is None:
            row = LoginAttemptCounter(
                key_hash=key,
                bucket_type=bucket_type,
                failed_attempts=0,
                window_started_at=now,
                last_attempt_at=now,
            )
            db.add(row)
            db.flush()
        window_start = row.window_started_at
        if window_start.tzinfo is None:
            window_start = window_start.replace(tzinfo=timezone.utc)
        if (now - window_start).total_seconds() > 900:
            row.failed_attempts = 0
            row.window_started_at = now
            row.blocked_until = None
        row.failed_attempts += 1
        row.last_attempt_at = now
        if row.failed_attempts >= threshold:
            row.blocked_until = now + timedelta(minutes=15)
        db.add(row)


def reset_pair_login_bucket(db: Session, *, client_ip: str, username: str) -> None:
    key = _login_bucket_key("PAIR", f"{client_ip}|{username}")
    row = db.scalar(select(LoginAttemptCounter).where(LoginAttemptCounter.key_hash == key))
    if row is not None:
        row.failed_attempts = 0
        row.blocked_until = None
        row.window_started_at = datetime.now(timezone.utc)
        db.add(row)
