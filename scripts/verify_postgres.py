from __future__ import annotations

import json
from datetime import UTC, datetime
from uuid import uuid4

from sqlalchemy import create_engine, text
from sqlalchemy.exc import DBAPIError

from app.core.config import get_settings

REQUIRED_TABLES = {
    "roles",
    "permissions",
    "role_permissions",
    "users",
    "user_sessions",
    "auth_login_attempts",
    "audit_events",
    "scopes",
    "scope_targets",
    "scope_snapshots",
    "scope_snapshot_targets",
    "assessments",
    "assessment_configs",
    "jobs",
    "job_events",
    "outbox_events",
    "policy_decisions",
    "worker_registrations",
    "execution_manifests",
}
REQUIRED_TRIGGERS = {
    "protect_audit_events_mutation",
    "protect_job_events_mutation",
    "protect_scope_snapshots_mutation",
    "protect_scope_snapshot_targets_mutation",
    "protect_policy_decisions_mutation",
    "protect_execution_manifests_mutation",
}
IMMUTABLE_TABLES = {
    "audit_events",
    "job_events",
    "scope_snapshots",
    "scope_snapshot_targets",
    "policy_decisions",
    "execution_manifests",
}


def _check(condition: bool, message: str) -> None:
    if not condition:
        raise RuntimeError(message)


def main() -> None:
    settings = get_settings()
    migration_url = settings.migration_database_url
    _check(bool(migration_url), "MIGRATION_DATABASE_URL is required for PostgreSQL verification")

    migration_engine = create_engine(migration_url, pool_pre_ping=True)
    runtime_engine = create_engine(settings.database_url, pool_pre_ping=True)
    results: dict[str, object] = {}

    try:
        with migration_engine.connect() as connection:
            version_num = int(connection.scalar(text("SHOW server_version_num")))
            _check(
                version_num >= 170000,
                f"Expected PostgreSQL 17+, found server_version_num={version_num}",
            )
            results["postgresql_version"] = connection.scalar(text("SHOW server_version"))

            current_user = connection.scalar(text("SELECT current_user"))
            role = connection.execute(
                text(
                    "SELECT rolsuper, rolcreatedb, rolcreaterole "
                    "FROM pg_roles WHERE rolname = current_user"
                )
            ).mappings().one()
            _check(not role["rolsuper"], "Migration role must not be PostgreSQL superuser")
            _check(not role["rolcreatedb"], "Migration role must not have CREATEDB")
            _check(not role["rolcreaterole"], "Migration role must not have CREATEROLE")
            _check(current_user == "cf_migrator", f"Expected cf_migrator, got {current_user}")
            _check(
                connection.scalar(
                    text("SELECT has_schema_privilege(current_user, 'public', 'CREATE')")
                ),
                "cf_migrator must own/create objects in public schema for migrations",
            )
            results["migration_role"] = current_user

            tables = set(
                connection.scalars(
                    text(
                        "SELECT table_name FROM information_schema.tables "
                        "WHERE table_schema = 'public' AND table_type = 'BASE TABLE'"
                    )
                ).all()
            )
            missing_tables = sorted(REQUIRED_TABLES - tables)
            _check(not missing_tables, f"Missing database tables: {missing_tables}")
            results["required_tables"] = len(REQUIRED_TABLES)
            seeded_roles = set(
                connection.scalars(
                    text("SELECT name FROM roles WHERE name IN ('ADMIN','ANALYST','AUDITOR')")
                )
                .all()
            )
            _check(seeded_roles == {"ADMIN", "ANALYST", "AUDITOR"}, "RBAC seed is incomplete")
            results["rbac_roles"] = sorted(seeded_roles)

            triggers = set(
                connection.scalars(
                    text(
                        "SELECT tg.tgname FROM pg_trigger tg "
                        "JOIN pg_class c ON c.oid = tg.tgrelid "
                        "JOIN pg_namespace n ON n.oid = c.relnamespace "
                        "WHERE n.nspname = 'public' AND NOT tg.tgisinternal AND tg.tgenabled <> 'D'"
                    )
                ).all()
            )
            missing_triggers = sorted(REQUIRED_TRIGGERS - triggers)
            _check(
                not missing_triggers,
                f"Missing enabled immutable-record triggers: {missing_triggers}",
            )
            results["immutable_triggers"] = sorted(REQUIRED_TRIGGERS)

            # Verify PostgreSQL accepts the queue-claim locking syntax without taking
            # a long-lived lock or changing any application data.
            connection.execute(text("SELECT id FROM jobs WHERE false FOR UPDATE SKIP LOCKED")).all()
            results["skip_locked_syntax"] = "PASS"

            # Exercise SKIP LOCKED with two independent PostgreSQL connections.
            # The probe row is created inside connection A's transaction and is
            # rolled back; connection B must not see/claim the locked row.
            probe_job_id = uuid4()
            probe_key = f"gate53-skip-locked-{probe_job_id}"
            with migration_engine.connect() as claimant_a, migration_engine.connect() as claimant_b:
                tx_a = claimant_a.begin()
                claimant_a.execute(
                    text(
                        "INSERT INTO jobs "
                        "(id, assessment_id, job_type, status, priority, idempotency_key, payload, "
                        "attempt, max_attempts, available_at, created_at, updated_at, "
                        "lease_generation) "
                        "VALUES (:id, NULL, 'INTERNAL_NOOP', 'QUEUED', 1, :key, "
                        "CAST(:payload AS JSON), 0, 1, :now, :now, :now, 0)"
                    ),
                    {
                        "id": probe_job_id,
                        "key": probe_key,
                        "payload": json.dumps({"handler": "internal.noop",
                            "execution_enabled": False}),
                        "now": datetime.now(UTC),
                    },
                )
                locked = claimant_a.execute(
                    text("SELECT id FROM jobs WHERE id = :id FOR UPDATE SKIP LOCKED"),
                    {"id": probe_job_id},
                ).scalar_one_or_none()
                _check(locked == probe_job_id,
                    "First PostgreSQL claimant did not lock its probe job")
                tx_b = claimant_b.begin()
                skipped = claimant_b.execute(
                    text("SELECT id FROM jobs WHERE id = :id FOR UPDATE SKIP LOCKED"),
                    {"id": probe_job_id},
                ).scalar_one_or_none()
                _check(skipped is None, "Second PostgreSQL claimant did not skip the locked job")
                tx_b.rollback()
                tx_a.rollback()
            results["skip_locked_two_connection_contention"] = "PASS"

            # Prove the audit trigger rejects mutation. End the inspection transaction,
            # then use an outer transaction plus a savepoint so the probe leaves no row.
            connection.rollback()
            probe_id = uuid4()
            action = "GATE_5_1_POSTGRES_TRIGGER_PROBE"
            outer_transaction = connection.begin()
            connection.execute(
                text(
                    "INSERT INTO audit_events "
                    "(id, actor_type, actor_user_id, action, resource_type, resource_id, result, "
                    "ip_address, request_id, correlation_id, metadata, created_at) "
                    "VALUES (:id, 'SYSTEM', NULL, :action, NULL, NULL, 'SUCCESS', NULL, "
                    "'gate-5-1-probe', NULL, CAST(:metadata AS JSON), :created_at)"
                ),
                {
                    "id": probe_id,
                    "action": action,
                    "metadata": json.dumps({"probe": True}),
                    "created_at": datetime.now(UTC),
                },
            )
            savepoint = connection.begin_nested()
            try:
                connection.execute(
                    text("UPDATE audit_events SET action = 'MUTATED' WHERE id = :id"),
                    {"id": probe_id},
                )
            except DBAPIError:
                savepoint.rollback()
                stored_action = connection.scalar(
                    text("SELECT action FROM audit_events WHERE id = :id"), {"id": probe_id}
                )
                _check(stored_action == action, "Audit row changed despite immutability trigger")
                results["audit_trigger_blocks_update"] = "PASS"
            else:
                savepoint.commit()
                outer_transaction.rollback()
                raise RuntimeError("Audit immutability trigger did not reject UPDATE")
            outer_transaction.rollback()

            # The PDP decision log is independently append-only. Verify its trigger
            # using a savepoint and roll the probe row back with the outer transaction.
            outer_transaction = connection.begin()
            decision_id = uuid4()
            connection.execute(
                text(
                    "INSERT INTO policy_decisions "
                    "(id, effect, action, policy_version, policy_hash, principal_type, "
                    "principal_id, actor_user_id, resource_type, resource_id, assessment_id, "
                    "scope_snapshot_id, job_id, "
                    "reason_code, request_id, correlation_id, metadata, evaluated_at) "
                    "VALUES (:id, 'DENY', 'job.claim', 'cyberfusion-policy/5.3.0', :policy_hash, "
                    "'SYSTEM', 'gate-5-2-probe', NULL, NULL, NULL, NULL, NULL, NULL, "
                    "'POLICY_CONFIGURATION_ERROR', 'gate-5-2-probe', NULL, "
                    "CAST(:metadata AS JSON), :evaluated_at)"
                ),
                {
                    "id": decision_id,
                    "policy_hash": "0" * 64,
                    "metadata": json.dumps({"probe": True}),
                    "evaluated_at": datetime.now(UTC),
                },
            )
            savepoint = connection.begin_nested()
            try:
                connection.execute(
                    text("UPDATE policy_decisions SET effect = 'ALLOW' WHERE id = :id"),
                    {"id": decision_id},
                )
            except DBAPIError:
                savepoint.rollback()
                stored_effect = connection.scalar(
                    text("SELECT effect FROM policy_decisions WHERE id = :id"), {"id": decision_id}
                )
                _check(
                    stored_effect == "DENY",
                    "Policy decision row changed despite immutability trigger",
                )
                results["policy_decision_trigger_blocks_update"] = "PASS"
            else:
                savepoint.commit()
                outer_transaction.rollback()
                raise RuntimeError("Policy decision immutability trigger did not reject UPDATE")
            outer_transaction.rollback()

        with runtime_engine.connect() as connection:
            runtime_user = connection.scalar(text("SELECT current_user"))
            role = connection.execute(
                text(
                    "SELECT rolsuper, rolcreatedb, rolcreaterole "
                    "FROM pg_roles WHERE rolname = current_user"
                )
            ).mappings().one()
            _check(not role["rolsuper"], "Runtime API role must not be PostgreSQL superuser")
            _check(not role["rolcreatedb"], "Runtime API role must not have CREATEDB")
            _check(not role["rolcreaterole"], "Runtime API role must not have CREATEROLE")
            _check(runtime_user == "cf_app", f"API must connect as cf_app, got {runtime_user}")
            _check(
                not connection.scalar(
                    text("SELECT has_schema_privilege(current_user, 'public', 'CREATE')")
                ),
                "Runtime API role must not have CREATE on public schema",
            )
            can_read_policy_decisions = connection.scalar(
                text(
                    "SELECT has_table_privilege(current_user, 'public.policy_decisions', 'SELECT')"
                )
            )
            can_insert_policy_decisions = connection.scalar(
                text(
                    "SELECT has_table_privilege(current_user, 'public.policy_decisions', 'INSERT')"
                )
            )
            _check(
                bool(can_read_policy_decisions and can_insert_policy_decisions),
                "Runtime role must be able to read and append policy decisions",
            )
            for table_name in IMMUTABLE_TABLES:
                has_update = connection.scalar(
                    text("SELECT has_table_privilege(current_user, :table_name, 'UPDATE')"),
                    {"table_name": f"public.{table_name}"},
                )
                has_delete = connection.scalar(
                    text("SELECT has_table_privilege(current_user, :table_name, 'DELETE')"),
                    {"table_name": f"public.{table_name}"},
                )
                _check(
                    not has_update and not has_delete,
                    f"Runtime role can mutate immutable table {table_name}",
                )
            _check(
                connection.scalar(
                    text("SELECT has_table_privilege(current_user, 'public.users', 'INSERT')")
                ),
                "Runtime API role must be able to create users via the controlled API/admin path",
            )
            for table_name in ("roles", "permissions", "role_permissions"):
                can_insert = connection.scalar(
                    text("SELECT has_table_privilege(current_user, :table_name, 'INSERT')"),
                    {"table_name": f"public.{table_name}"},
                )
                can_update = connection.scalar(
                    text("SELECT has_table_privilege(current_user, :table_name, 'UPDATE')"),
                    {"table_name": f"public.{table_name}"},
                )
                can_delete = connection.scalar(
                    text("SELECT has_table_privilege(current_user, :table_name, 'DELETE')"),
                    {"table_name": f"public.{table_name}"},
                )
                _check(
                    not can_insert and not can_update and not can_delete,
                    f"Runtime role must be read-only for RBAC table {table_name}",
                )
            results["runtime_role"] = runtime_user
            results["runtime_role_least_privilege"] = "PASS"

        worker_url = settings.worker_database_url
        _check(bool(worker_url),
            "WORKER_DATABASE_URL is required for Gate 5.3 PostgreSQL verification")
        worker_engine = create_engine(worker_url, pool_pre_ping=True)
        try:
            with worker_engine.connect() as connection:
                worker_user = connection.scalar(text("SELECT current_user"))
                _check(worker_user == "cf_worker",
                    f"Worker must connect as cf_worker, got {worker_user}")
                worker_role = connection.execute(
                    text(
                        "SELECT rolsuper, rolcreatedb, rolcreaterole "
                        "FROM pg_roles WHERE rolname = current_user"
                    )
                ).mappings().one()
                _check(
                    not worker_role["rolsuper"]
                    and not worker_role["rolcreatedb"]
                    and not worker_role["rolcreaterole"],
                    "Worker role has excessive database-level privileges",
                )
                _check(
                    not connection.scalar(
                        text(
                            "SELECT has_schema_privilege(current_user, "
                            "'public', 'CREATE')"
                        )
                    ),
                    "Worker must not have CREATE on public schema",
                )
                _check(
                    connection.scalar(
                        text(
                            "SELECT has_table_privilege(current_user, "
                            "'public.jobs', 'SELECT')"
                        )
                    ),
                    "Worker must be able to read jobs",
                )
                _check(
                    connection.scalar(
                        text(
                            "SELECT has_column_privilege(current_user, "
                            "'public.jobs', 'status', 'UPDATE')"
                        )
                    ),
                    "Worker must be able to update leased job state",
                )
                _check(
                    connection.scalar(
                        text(
                            "SELECT has_table_privilege(current_user, "
                            "'public.execution_manifests', 'INSERT')"
                        )
                    ),
                    "Worker must be able to append execution manifests",
                )
                _check(
                    not connection.scalar(
                        text(
                            "SELECT has_table_privilege(current_user, "
                            "'public.execution_manifests', 'UPDATE')"
                        )
                    ),
                    "Worker must not be able to mutate manifests",
                )
                _check(
                    not connection.scalar(
                        text(
                            "SELECT has_table_privilege(current_user, "
                            "'public.execution_manifests', 'DELETE')"
                        )
                    ),
                    "Worker must not be able to delete manifests",
                )
                _check(
                    not connection.scalar(
                        text(
                            "SELECT has_table_privilege(current_user, "
                            "'public.worker_registrations', 'UPDATE')"
                        )
                    ),
                    "Worker must not have table-wide update on its registry",
                )
                _check(
                    connection.scalar(
                        text(
                            "SELECT has_column_privilege(current_user, "
                            "'public.worker_registrations', 'last_seen_at', 'UPDATE')"
                        )
                    ),
                    "Worker must be able to update its heartbeat timestamp",
                )
                _check(
                    connection.scalar(
                        text(
                            "SELECT has_column_privilege(current_user, "
                            "'public.worker_registrations', 'updated_at', 'UPDATE')"
                        )
                    ),
                    "Worker must be able to update its registry modification timestamp",
                )
                _check(
                    not connection.scalar(
                        text(
                            "SELECT has_column_privilege(current_user, "
                            "'public.worker_registrations', 'token_hash', 'UPDATE')"
                        )
                    ),
                    "Worker must not change its authentication token hash",
                )
                _check(
                    not connection.scalar(
                        text(
                            "SELECT has_column_privilege(current_user, "
                            "'public.worker_registrations', 'status', 'UPDATE')"
                        )
                    ),
                    "Worker must not activate or revoke worker registrations",
                )
                results["worker_role"] = worker_user
                results["worker_role_least_privilege"] = "PASS"
        finally:
            worker_engine.dispose()

        print(json.dumps({"status": "PASS", "checks": results}, indent=2, default=str))
    finally:
        migration_engine.dispose()
        runtime_engine.dispose()


if __name__ == "__main__":
    main()
