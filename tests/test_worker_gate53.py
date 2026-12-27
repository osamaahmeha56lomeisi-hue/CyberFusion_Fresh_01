from __future__ import annotations

import hashlib
import json
from uuid import UUID, uuid4

import pytest
from sqlalchemy import select

from app.models import (
    Assessment,
    AuditEvent,
    ExecutionManifest,
    Job,
    JobEvent,
    OutboxEvent,
    PolicyDecision,
    Role,
    Scope,
    ScopeSnapshot,
    ScopeTarget,
    User,
    WorkerRegistration,
    utcnow,
)
from app.worker.supervisor import WorkerAuthorizationError, run_once, verify_manifest_hash

WORKER_ID = "test-worker-gate53"
WORKER_TOKEN = "a" * 64


def _canonical(value: dict) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _create_queued_job(session_factory, *, corrupt_snapshot: bool = False,
    handler: str = "internal.noop") -> tuple[str, str]:
    scope_id = uuid4()
    snapshot_id = uuid4()
    assessment_id = uuid4()
    job_id = uuid4()
    now = utcnow()
    target_data = [{
        "target": "192.0.2.22",
        "canonical_target": "192.0.2.22",
        "target_type": "IP",
        "constraints": {},
    }]
    snapshot_body = {
        "scope_id": str(scope_id),
        "scope_version": 1,
        "policy_version": "policy-v1",
        "valid_from": None,
        "valid_until": None,
        "targets": target_data,
    }
    digest = hashlib.sha256(_canonical(snapshot_body).encode("utf-8")).hexdigest()
    with session_factory() as db:
        role = Role(name="WORKER_TEST_ADMIN", description="test")
        db.add(role)
        db.flush()
        user = User(
            username=f"worker-test-{uuid4().hex[:8]}",
            email=f"{uuid4().hex}@example.test",
            password_hash=hashlib.sha256(b"test-only-placeholder").hexdigest(),
            role_id=role.id,
            status="ACTIVE",
        )
        db.add(user)
        db.flush()
        scope = Scope(
            id=scope_id,
            owner_id=user.id,
            name="Worker Gate 5.3 Lab",
            description="Test-only controlled target",
            status="ACTIVE",
            version=1,
            created_at=now,
            updated_at=now,
        )
        db.add(scope)
        db.add(ScopeTarget(
            scope_id=scope_id,
            target="192.0.2.22",
            canonical_target="192.0.2.22",
            target_type="IP",
            constraints_json={},
            created_at=now,
        ))
        db.add(ScopeSnapshot(
            id=snapshot_id,
            scope_id=scope_id,
            scope_version=1,
            policy_version="policy-v1",
            snapshot_hash=("0" * 64 if corrupt_snapshot else digest),
            snapshot_json=snapshot_body,
            approved_by=user.id,
            approved_at=now,
            created_at=now,
        ))
        # Persist the complete scope graph before inserting the assessment FK.
        db.flush()
        db.add(Assessment(
            id=assessment_id,
            scope_id=scope_id,
            scope_snapshot_id=snapshot_id,
            created_by=user.id,
            objective="Prepare a test-only execution manifest for an approved lab job.",
            status="QUEUED",
            version=1,
            created_at=now,
        ))
        db.add(Job(
            id=job_id,
            assessment_id=assessment_id,
            job_type="INTERNAL_NOOP",
            status="QUEUED",
            priority=100,
            idempotency_key=f"worker-test-{uuid4().hex}",
            payload={
                "handler": handler,
                "purpose": "gate53_worker_manifest_test",
                "execution_enabled": False,
                "scope_snapshot_id": str(snapshot_id),
            },
            attempt=0,
            max_attempts=1,
            available_at=now,
            created_at=now,
            updated_at=now,
        ))
        db.add(WorkerRegistration(
            worker_id=WORKER_ID,
            token_hash=hashlib.sha256(WORKER_TOKEN.encode("utf-8")).hexdigest(),
            allowed_job_types=["INTERNAL_NOOP"],
            status="ACTIVE",
            created_at=now,
            updated_at=now,
        ))
        db.commit()
    return str(job_id), str(assessment_id)


def test_worker_claims_and_prepares_immutable_non_executable_manifest(session_factory):
    job_id, assessment_id = _create_queued_job(session_factory)

    result = run_once(
        session_factory,
        worker_id=WORKER_ID,
        worker_token=WORKER_TOKEN,
        lease_seconds=60,
    )

    assert result is not None
    assert result["status"] == "NEEDS_REVIEW"
    assert result["execution_enabled"] is False
    assert result["manifest_hash_valid"] is True

    with session_factory() as db:
        job = db.get(Job, UUID(job_id))
        assessment = db.get(Assessment, UUID(assessment_id))
        manifest = db.scalar(
            select(ExecutionManifest).where(
                ExecutionManifest.job_id == UUID(job_id)
            )
        )
        assert job is not None and job.status == "NEEDS_REVIEW"
        assert job.locked_by is None and job.lease_token is None
        assert job.lease_generation == 1 and job.attempt == 1
        assert assessment is not None and assessment.status == "QUEUED"
        assert manifest is not None
        assert verify_manifest_hash(manifest.manifest_json, manifest.manifest_hash)
        execution = manifest.manifest_json["execution"]
        assert execution["mode"] == "PREPARE_ONLY"
        assert execution["tool_execution_enabled"] is False
        assert execution["external_network_access"] is False
        assert execution["allowed_tools"] == []
        assert execution["allowed_destinations"] == []
        assert (
            db.scalar(select(PolicyDecision).where(PolicyDecision.action == "job.claim"))
            is not None
        )
        assert (
            db.scalar(
                select(AuditEvent).where(
                    AuditEvent.action == "JOB_MANIFEST_PREPARED"
                )
            )
            is not None
        )
        assert db.scalar(select(JobEvent).where(JobEvent.new_status == "NEEDS_REVIEW")) is not None

    # A second pass cannot claim the already quarantined/prepared job or create a duplicate
    # manifest.
    assert run_once(session_factory, worker_id=WORKER_ID, worker_token=WORKER_TOKEN) is None
    with session_factory() as db:
        assert len(db.scalars(select(ExecutionManifest)).all()) == 1


def test_worker_rejects_invalid_registration_token(session_factory):
    _create_queued_job(session_factory)
    with pytest.raises(WorkerAuthorizationError):
        run_once(session_factory, worker_id=WORKER_ID, worker_token="wrong-token-" + "x" * 32)
    with session_factory() as db:
        job = db.scalar(select(Job))
        assert job is not None and job.status == "QUEUED"
        assert db.scalar(select(ExecutionManifest)) is None


def test_worker_rejects_revoked_registration(session_factory):
    _create_queued_job(session_factory)
    with session_factory() as db:
        registration = db.scalar(
            select(WorkerRegistration).where(WorkerRegistration.worker_id == WORKER_ID)
        )
        assert registration is not None
        registration.status = "REVOKED"
        db.commit()

    with pytest.raises(WorkerAuthorizationError, match="revoked"):
        run_once(session_factory, worker_id=WORKER_ID, worker_token=WORKER_TOKEN)

    with session_factory() as db:
        job = db.scalar(select(Job))
        assert job is not None and job.status == "QUEUED"
        assert db.scalar(select(ExecutionManifest)) is None


def test_worker_quarantines_snapshot_hash_mismatch_without_manifest(session_factory):
    _create_queued_job(session_factory, corrupt_snapshot=True)
    result = run_once(session_factory, worker_id=WORKER_ID, worker_token=WORKER_TOKEN)
    assert result is not None
    assert result["status"] == "NEEDS_REVIEW"
    assert result["manifest_created"] is False
    assert result["reason"] == "SCOPE_SNAPSHOT_INVALID"
    with session_factory() as db:
        job = db.scalar(select(Job))
        assert job is not None and job.status == "NEEDS_REVIEW"
        assert job.last_error_code == "SCOPE_SNAPSHOT_INVALID"
        assert db.scalar(select(ExecutionManifest)) is None


def test_worker_quarantines_unregistered_handler_without_execution_manifest(session_factory):
    _create_queued_job(session_factory, handler="arbitrary.command")
    result = run_once(session_factory, worker_id=WORKER_ID, worker_token=WORKER_TOKEN)
    assert result is not None
    assert result["status"] == "NEEDS_REVIEW"
    assert result["reason"] == "UNSUPPORTED_JOB_HANDLER"
    with session_factory() as db:
        assert db.scalar(select(ExecutionManifest)) is None


def test_supervisor_recovers_expired_fenced_lease(session_factory):
    from datetime import timedelta

    job_id, _ = _create_queued_job(session_factory)
    with session_factory() as db:
        job = db.get(Job, UUID(job_id))
        assert job is not None
        job.status = "RUNNING"
        job.attempt = 1
        job.lease_generation = 1
        job.lease_token = uuid4()
        job.locked_by = "dead-worker"
        job.locked_until = utcnow() - timedelta(seconds=30)
        db.commit()

    result = run_once(session_factory, worker_id=WORKER_ID, worker_token=WORKER_TOKEN)
    assert result is None

    with session_factory() as db:
        job = db.get(Job, UUID(job_id))
        assert job is not None and job.status == "FAILED"
        assert job.last_error_code == "WORKER_LEASE_EXPIRED"
        assert job.locked_by is None and job.lease_token is None
        recovery = db.scalar(select(JobEvent).where(
            JobEvent.job_id == UUID(job_id), JobEvent.new_status == "FAILED"
        ))
        assert recovery is not None
        event = db.scalar(select(AuditEvent).where(AuditEvent.action == "JOB_LEASE_EXPIRED"))
        assert event is not None


def test_worker_does_not_persist_manifest_if_lease_expires_before_finalization(session_factory,
    monkeypatch):
    """The final fencing check must reject a lease that expires during preparation."""
    from datetime import timedelta
    from uuid import UUID

    from app.models import OutboxEvent
    from app.worker import supervisor

    job_id, _ = _create_queued_job(session_factory)
    claim_time = utcnow()
    claim = supervisor._claim_one(
        session_factory,
        worker_id=WORKER_ID,
        worker_token=WORKER_TOKEN,
        lease_seconds=60,
    )
    assert claim is not None
    # The initial preparation check sees a valid lease; the final check sees it expired.
    ticks = iter([claim_time + timedelta(seconds=1), claim_time + timedelta(seconds=61)])
    monkeypatch.setattr(supervisor, "utcnow", lambda: next(ticks))

    with pytest.raises(supervisor.WorkerLeaseError, match="expired or was fenced"):
        supervisor._prepare_manifest(
            session_factory,
            claim=claim,
            worker_id=WORKER_ID,
            worker_token=WORKER_TOKEN,
        )

    with session_factory() as db:
        job = db.get(Job, UUID(job_id))
        assert job is not None and job.status == "RUNNING"
        assert job.lease_token is not None
        assert db.scalar(select(ExecutionManifest)) is None
        assert db.scalar(select(OutboxEvent)) is None
        assert (
            db.scalar(
                select(AuditEvent).where(
                    AuditEvent.action == "JOB_MANIFEST_PREPARED"
                )
            )
            is None
        )


def test_postgres_two_worker_sessions_claim_one_job():
    """Exercise the real supervisor claim path with two independent PostgreSQL sessions."""
    import os
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier
    from uuid import UUID

    from sqlalchemy import create_engine, func
    from sqlalchemy.orm import sessionmaker

    from app.worker.supervisor import _claim_one, _prepare_manifest

    migration_url = os.environ.get("MIGRATION_DATABASE_URL")
    worker_url = os.environ.get("WORKER_DATABASE_URL")
    if not migration_url or not worker_url:
        pytest.skip("PostgreSQL migration and worker URLs are required for this integration test")

    migration_engine = create_engine(migration_url, pool_pre_ping=True)
    worker_engine = create_engine(worker_url, pool_pre_ping=True)
    migration_factory = sessionmaker(
        bind=migration_engine, autoflush=False, expire_on_commit=False
    )
    worker_factory = sessionmaker(
        bind=worker_engine, autoflush=False, expire_on_commit=False
    )
    second_worker_id = "test-worker-gate53-concurrent-2"
    second_worker_token = "b" * 64

    try:
        job_id, _ = _create_queued_job(migration_factory)
        with migration_factory() as db:
            db.add(WorkerRegistration(
                worker_id=second_worker_id,
                token_hash=hashlib.sha256(second_worker_token.encode("utf-8")).hexdigest(),
                allowed_job_types=["INTERNAL_NOOP"],
                status="ACTIVE",
                created_at=utcnow(),
                updated_at=utcnow(),
            ))
            db.commit()

        start_together = Barrier(2)

        identities = [
            (WORKER_ID, WORKER_TOKEN),
            (second_worker_id, second_worker_token),
        ]

        def claim(worker_id: str, token: str):
            start_together.wait(timeout=10)
            outcome = _claim_one(
                worker_factory,
                worker_id=worker_id,
                worker_token=token,
                lease_seconds=60,
            )
            return worker_id, token, outcome

        with ThreadPoolExecutor(max_workers=2) as pool:
            futures = [pool.submit(claim, worker_id, token) for worker_id, token in identities]
            outcomes = [future.result(timeout=20) for future in futures]

        claims = [outcome for outcome in outcomes if outcome[2] is not None]
        outcome_summary = [(worker_id, outcome is not None) for worker_id, _, outcome in outcomes]
        assert len(claims) == 1, (
            f"Expected exactly one worker claim; claimed status by worker: {outcome_summary!r}"
        )
        winning_worker_id, winning_worker_token, claim_data = claims[0]

        # Complete the preparation path using the dedicated least-privilege worker
        # connection, not the migration owner connection.
        prepared = _prepare_manifest(
            worker_factory,
            claim=claim_data,
            worker_id=winning_worker_id,
            worker_token=winning_worker_token,
        )
        assert prepared["status"] == "NEEDS_REVIEW"
        assert prepared["execution_enabled"] is False
        assert prepared["manifest_hash_valid"] is True

        with migration_factory() as db:
            job = db.get(Job, UUID(job_id))
            assert job is not None
            assert job.status == "NEEDS_REVIEW"
            assert job.attempt == 1
            assert job.lease_generation == 1
            assert job.lease_token is None
            assert job.locked_by is None
            assert db.scalar(
                select(func.count()).select_from(JobEvent).where(
                    JobEvent.job_id == job.id,
                    JobEvent.new_status == "RUNNING",
                )
            ) == 1
            assert db.scalar(
                select(func.count()).select_from(AuditEvent).where(
                    AuditEvent.action == "JOB_CLAIMED",
                    AuditEvent.resource_id == job.id,
                )
            ) == 1
            assert db.scalar(
                select(func.count()).select_from(PolicyDecision).where(
                    PolicyDecision.action == "job.claim",
                    PolicyDecision.job_id == str(job.id),
                )
            ) == 1
            manifest = db.scalar(
                select(ExecutionManifest).where(ExecutionManifest.job_id == job.id)
            )
            assert manifest is not None
            assert verify_manifest_hash(manifest.manifest_json, manifest.manifest_hash)
            assert manifest.manifest_json["execution"]["tool_execution_enabled"] is False
            assert db.scalar(
                select(func.count()).select_from(OutboxEvent).where(
                    OutboxEvent.event_type == "JOB_MANIFEST_PREPARED",
                    OutboxEvent.aggregate_id == job.id,
                )
            ) == 1
            assert db.scalar(
                select(func.count()).select_from(AuditEvent).where(
                    AuditEvent.action == "JOB_MANIFEST_PREPARED",
                    AuditEvent.resource_id == job.id,
                )
            ) == 1
    finally:
        worker_engine.dispose()
        migration_engine.dispose()
