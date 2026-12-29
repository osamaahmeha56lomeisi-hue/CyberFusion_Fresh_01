from __future__ import annotations

import argparse
import getpass
import hashlib
import re
from datetime import UTC, datetime

from sqlalchemy import create_engine, select, text, update
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.crypto import hash_password
from app.db.session import get_session_factory
from app.models import Role, User, UserSession, WorkerRegistration, utcnow
from app.security.rbac import seed_rbac
from app.services.audit import record_audit_event


def _normalized_username(value: str) -> str:
    username = value.strip().lower()
    if not re.fullmatch(r"[a-z0-9][a-z0-9_.-]{2,99}", username):
        raise ValueError(
            "Username must be 3-100 chars: lowercase letters, digits, "
            "dot, underscore, hyphen"
        )
    return username


def command_seed_rbac() -> None:
    settings = get_settings()
    database_url = settings.migration_database_url or settings.database_url
    engine = create_engine(database_url, pool_pre_ping=True)
    try:
        with engine.connect() as connection:
            if connection.dialect.name == "postgresql":
                current_user = connection.exec_driver_sql("SELECT current_user").scalar_one()
                if current_user != "cf_migrator":
                    raise SystemExit("RBAC seeding must use MIGRATION_DATABASE_URL as cf_migrator.")
        with Session(engine) as db:
            seed_rbac(db)
    finally:
        engine.dispose()
    print("RBAC roles and permissions seeded using the migration role.")


def command_create_admin() -> None:
    settings = get_settings()
    factory = get_session_factory(settings)
    username = _normalized_username(input("Admin username: "))
    email_value = input("Admin email (optional): ").strip() or None
    password = getpass.getpass("Admin password (minimum 14 characters): ")
    confirmation = getpass.getpass("Confirm password: ")
    if len(password) < 14:
        raise SystemExit("Password must contain at least 14 characters.")
    if password != confirmation:
        raise SystemExit("Passwords do not match.")

    with factory() as db:
        admin_role = db.scalar(select(Role).where(Role.name == "ADMIN"))
        if admin_role is None:
            raise SystemExit("RBAC is not seeded. Run: python -m app.cli seed-rbac")
        if db.scalar(select(User).where(User.username == username)):
            raise SystemExit("Username already exists.")
        if email_value and db.scalar(select(User).where(User.email == email_value)):
            raise SystemExit("Email already exists.")
        db.add(
            User(
                username=username,
                email=email_value,
                password_hash=hash_password(password),
                role_id=admin_role.id,
                status="ACTIVE",
            )
        )
        db.commit()
    print(f"Administrator '{username}' created. No default password was used.")


def command_reset_admin_password() -> None:
    """Perform a local break-glass reset for an existing ACTIVE ADMIN account.

    This command is intentionally unavailable through the HTTP API. It uses the
    runtime application DB role, changes only the password hash, revokes that
    user's sessions, and records an append-only audit event in one transaction.
    Login throttling is deliberately not cleared; its normal cooldown remains.
    """
    settings = get_settings()
    factory = get_session_factory(settings)
    username = _normalized_username(input("Existing administrator username: "))
    password = getpass.getpass("New password (minimum 14 characters): ")
    confirmation = getpass.getpass("Confirm new password: ")
    if len(password) < 14:
        raise SystemExit("Password must contain at least 14 characters.")
    if password != confirmation:
        raise SystemExit("Passwords do not match.")

    with factory() as db:
        if db.get_bind().dialect.name != "postgresql":
            raise SystemExit("Refusing password recovery outside the PostgreSQL runtime database.")
        db_role = db.execute(text("SELECT current_user")).scalar_one()
        if db_role != "cf_app":
            raise SystemExit("Refusing password recovery unless connected as the cf_app runtime role.")

        user = db.scalar(
            select(User).join(User.role).where(
                User.username == username,
                Role.name == "ADMIN",
                User.status == "ACTIVE",
            )
        )
        if user is None:
            raise SystemExit("No ACTIVE ADMIN account matches that username; no changes were made.")

        now = datetime.now(UTC)
        user.password_hash = hash_password(password)
        user.updated_at = now
        revoked = db.execute(
            update(UserSession)
            .where(UserSession.user_id == user.id, UserSession.revoked_at.is_(None))
            .values(revoked_at=now)
        )
        record_audit_event(
            db,
            action="AUTH_PASSWORD_RESET",
            result="SUCCESS",
            actor_type="SYSTEM",
            resource_type="USER",
            resource_id=user.id,
            metadata={
                "method": "local_cli_break_glass",
                "sessions_revoked": revoked.rowcount or 0,
            },
        )
        db.commit()

    print(
        f"Password reset completed for ACTIVE administrator '{username}'. "
        "Existing sessions were revoked; login throttling was not changed."
    )


def command_grant_runtime_permissions() -> None:
    """Grant least-privilege table access to the non-owner cf_app role.

    This command must run using the cf_migrator connection, after Alembic migrations.
    """
    settings = get_settings()
    migration_url = settings.migration_database_url or settings.database_url
    engine = create_engine(migration_url, pool_pre_ping=True)
    statements = [
        "GRANT USAGE ON SCHEMA public TO cf_app",
        "GRANT SELECT, INSERT, UPDATE ON ALL TABLES IN SCHEMA public TO cf_app",
        "GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO cf_app",
        (
            "REVOKE UPDATE, DELETE ON TABLE audit_events, job_events, scope_snapshots, "
            "scope_snapshot_targets, policy_decisions FROM cf_app"
        ),
        "REVOKE INSERT, UPDATE, DELETE ON TABLE roles, permissions, role_permissions FROM cf_app",
        (
            "REVOKE INSERT, UPDATE, DELETE ON TABLE worker_registrations, "
            "execution_manifests FROM cf_app"
        ),
        "GRANT SELECT ON TABLE worker_registrations, execution_manifests TO cf_app",
        (
            "ALTER DEFAULT PRIVILEGES FOR ROLE cf_migrator IN SCHEMA public "
            "GRANT SELECT, INSERT, UPDATE ON TABLES TO cf_app"
        ),
        (
            "ALTER DEFAULT PRIVILEGES FOR ROLE cf_migrator IN SCHEMA public "
            "GRANT USAGE, SELECT ON SEQUENCES TO cf_app"
        ),
    ]
    with engine.begin() as connection:
        if connection.dialect.name != "postgresql":
            raise SystemExit("Runtime permission grants must be applied against PostgreSQL.")
        current_user = connection.exec_driver_sql("SELECT current_user").scalar_one()
        if current_user != "cf_migrator":
            raise SystemExit(
                "Refusing to grant runtime permissions: connect with "
                "MIGRATION_DATABASE_URL as cf_migrator."
            )
        for statement in statements:
            connection.exec_driver_sql(statement)
    engine.dispose()
    print("Least-privilege grants applied to cf_app.")


def _migration_engine_and_assert():
    settings = get_settings()
    migration_url = settings.migration_database_url or settings.database_url
    engine = create_engine(migration_url, pool_pre_ping=True)
    with engine.connect() as connection:
        if connection.dialect.name != "postgresql":
            engine.dispose()
            raise SystemExit("This command requires PostgreSQL.")
        current_user = connection.exec_driver_sql("SELECT current_user").scalar_one()
        if current_user != "cf_migrator":
            engine.dispose()
            raise SystemExit("This command must run using MIGRATION_DATABASE_URL as cf_migrator.")
    return settings, engine


def command_ensure_worker_role_grants() -> None:
    """Apply narrow privileges to a pre-created cf_worker login role."""
    settings, engine = _migration_engine_and_assert()
    statements = [
        "GRANT USAGE ON SCHEMA public TO cf_worker",
        (
            "GRANT SELECT ON worker_registrations, jobs, assessments, scopes, scope_targets, "
            "scope_snapshots, scope_snapshot_targets TO cf_worker"
        ),
        (
            "GRANT UPDATE (status, attempt, available_at, started_at, completed_at, locked_by, "
            "locked_until, heartbeat_at, updated_at, lease_generation, lease_token, "
            "last_error_code, last_error_message) ON jobs TO cf_worker"
        ),
        (
            "GRANT INSERT ON job_events, execution_manifests, policy_decisions, audit_events, "
            "outbox_events TO cf_worker"
        ),
        (
            "GRANT SELECT ON job_events, execution_manifests, policy_decisions, audit_events "
            "TO cf_worker"
        ),
        (
            "REVOKE UPDATE, DELETE ON execution_manifests, job_events, policy_decisions, "
            "audit_events FROM cf_worker"
        ),
        "REVOKE INSERT, UPDATE, DELETE ON worker_registrations FROM cf_worker",
        "GRANT UPDATE (last_seen_at, updated_at) ON worker_registrations TO cf_worker",
    ]
    with engine.begin() as connection:
        role_exists = connection.execute(
            text("SELECT 1 FROM pg_roles WHERE rolname = 'cf_worker'")
        ).scalar_one_or_none()
        if not role_exists:
            raise SystemExit(
                "cf_worker PostgreSQL role is missing. Run "
                "scripts/Install-Gate53.ps1 to create it safely."
            )
        for statement in statements:
            connection.exec_driver_sql(statement)
    engine.dispose()
    print("Least-privilege cf_worker grants applied.")


def command_register_worker() -> None:
    settings, engine = _migration_engine_and_assert()
    worker_id = settings.cyberfusion_worker_id.strip()
    token = settings.cyberfusion_worker_token or ""
    if not worker_id or len(worker_id) > 150 or len(token) < 32:
        engine.dispose()
        raise SystemExit(
            "CYBERFUSION_WORKER_ID and a 32+ character "
            "CYBERFUSION_WORKER_TOKEN are required."
        )
    digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
    from sqlalchemy.orm import Session
    with Session(engine, autoflush=False, expire_on_commit=False) as db:
        row = db.scalar(select(WorkerRegistration).where(WorkerRegistration.worker_id == worker_id))
        if row is None:
            db.add(WorkerRegistration(
                worker_id=worker_id,
                token_hash=digest,
                allowed_job_types=["INTERNAL_NOOP"],
                status="ACTIVE",
                created_at=utcnow(),
                updated_at=utcnow(),
            ))
        else:
            row.token_hash = digest
            row.allowed_job_types = ["INTERNAL_NOOP"]
            row.status = "ACTIVE"
            row.updated_at = utcnow()
        db.commit()
    engine.dispose()
    print(f"Worker '{worker_id}' registered for INTERNAL_NOOP manifest preparation only.")


def main() -> None:
    parser = argparse.ArgumentParser(prog="cyberfusion")
    parser.add_argument(
        "command",
        choices=[
            "seed-rbac",
            "create-admin",
            "reset-admin-password",
            "grant-runtime-permissions",
            "ensure-worker-role-grants",
            "register-worker",
        ],
    )
    args = parser.parse_args()
    if args.command == "seed-rbac":
        command_seed_rbac()
    elif args.command == "create-admin":
        command_create_admin()
    elif args.command == "reset-admin-password":
        command_reset_admin_password()
    elif args.command == "grant-runtime-permissions":
        command_grant_runtime_permissions()
    elif args.command == "ensure-worker-role-grants":
        command_ensure_worker_role_grants()
    elif args.command == "register-worker":
        command_register_worker()


if __name__ == "__main__":
    main()
