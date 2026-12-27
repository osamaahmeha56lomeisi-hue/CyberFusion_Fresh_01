from __future__ import annotations

import hashlib
import hmac
import json
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID, uuid4

from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from app.models import (
    Assessment,
    ExecutionManifest,
    Job,
    JobEvent,
    OutboxEvent,
    Scope,
    ScopeSnapshot,
    WorkerRegistration,
    utcnow,
)
from app.security.policy import POLICY_HASH, POLICY_VERSION, DecisionEffect, PolicyContext
from app.services.assessments import verify_snapshot
from app.services.audit import record_audit_event
from app.services.policy import evaluate_and_record_policy

MANIFEST_VERSION = "cyberfusion-execution-manifest/1.0"
_ALLOWED_JOB_TYPES = {"INTERNAL_NOOP"}
_ALLOWED_HANDLERS = {"internal.noop"}


class WorkerAuthorizationError(RuntimeError):
    """Raised when a worker identity is absent, revoked, or has an invalid token."""


class WorkerLeaseError(RuntimeError):
    """Raised when a worker attempts to act without its current fencing lease."""


def _canonical_json(value: dict[str, Any]) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _token_digest(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def verify_manifest_hash(manifest_json: dict[str, Any], expected_hash: str) -> bool:
    actual = hashlib.sha256(_canonical_json(manifest_json).encode("utf-8")).hexdigest()
    return hmac.compare_digest(actual, expected_hash)


def _registered_worker(
    db: Session, *, worker_id: str, worker_token: str
) -> WorkerRegistration:
    # Serialize worker authorization with registration revocation/rotation.
    # The worker role has column-scoped UPDATE permission for its heartbeat fields,
    # which is sufficient for PostgreSQL row-level SELECT FOR UPDATE.
    registration = db.scalar(
        select(WorkerRegistration)
        .where(WorkerRegistration.worker_id == worker_id)
        .with_for_update()
    )
    if registration is None or registration.status != "ACTIVE":
        raise WorkerAuthorizationError("Worker is not registered or has been revoked")
    if not hmac.compare_digest(registration.token_hash, _token_digest(worker_token)):
        raise WorkerAuthorizationError("Worker authentication failed")
    return registration


def _recover_expired_leases(
    session_factory: sessionmaker[Session], *, worker_id: str, worker_token: str
) -> int:
    """Recover expired jobs only while holding the worker's current authorization lock."""
    now = utcnow()
    recovered = 0
    with session_factory() as db:
        registration = _registered_worker(db, worker_id=worker_id, worker_token=worker_token)
        allowed_job_types = set(registration.allowed_job_types).intersection(_ALLOWED_JOB_TYPES)
        if not allowed_job_types:
            db.commit()
            return 0
        statement = (
            select(Job)
            .where(
                Job.status == "RUNNING",
                Job.locked_until.is_not(None),
                Job.locked_until <= now,
                Job.job_type.in_(sorted(allowed_job_types)),
            )
            .order_by(Job.locked_until.asc())
            .limit(100)
        )
        if db.bind is not None and db.bind.dialect.name == "postgresql":
            statement = statement.with_for_update(skip_locked=True)
        else:
            statement = statement.with_for_update()
        rows = db.scalars(statement).all()
        for job in rows:
            previous = job.status
            if job.attempt < job.max_attempts:
                job.status = "RETRY_WAIT"
                job.available_at = now
                new_status = "RETRY_WAIT"
            else:
                job.status = "FAILED"
                job.completed_at = now
                new_status = "FAILED"
            job.locked_by = None
            job.locked_until = None
            job.lease_token = None
            job.heartbeat_at = now
            job.last_error_code = "WORKER_LEASE_EXPIRED"
            job.last_error_message = (
                "The previous worker lease expired; "
                "its fencing token is no longer valid."
            )
            job.updated_at = now
            db.add(JobEvent(
                job_id=job.id,
                previous_status=previous,
                new_status=new_status,
                actor_type="SERVICE",
                actor_id=worker_id,
                message="Expired worker lease recovered by the supervisor.",
                metadata_json={"attempt": job.attempt, "lease_generation": job.lease_generation},
            ))
            record_audit_event(
                db,
                action="JOB_LEASE_EXPIRED",
                result="FAILED" if new_status == "FAILED" else "PARTIAL",
                actor_type="SERVICE",
                resource_type="JOB",
                resource_id=job.id,
                metadata={"worker_id": worker_id, "new_status": new_status, "attempt": job.attempt},
            )
            recovered += 1
        db.commit()
    return recovered


def _claim_one(
    session_factory: sessionmaker[Session],
    *,
    worker_id: str,
    worker_token: str,
    lease_seconds: int,
) -> dict[str, Any] | None:
    now = utcnow()
    with session_factory() as db:
        registration = _registered_worker(db, worker_id=worker_id, worker_token=worker_token)
        registration.last_seen_at = now
        allowed_types = sorted(set(registration.allowed_job_types).intersection(_ALLOWED_JOB_TYPES))
        if not allowed_types:
            db.commit()
            return None

        statement = (
            select(Job)
            .where(
                Job.status.in_(["QUEUED", "RETRY_WAIT"]),
                Job.available_at <= now,
                Job.job_type.in_(allowed_types),
                Job.attempt < Job.max_attempts,
            )
            .order_by(Job.priority.asc(), Job.available_at.asc(), Job.created_at.asc())
            .limit(1)
        )
        if db.bind is not None and db.bind.dialect.name == "postgresql":
            statement = statement.with_for_update(skip_locked=True)
        else:
            statement = statement.with_for_update()

        job = db.scalar(statement)
        if job is None:
            db.commit()
            return None

        context = PolicyContext(
            action="job.claim",
            principal_type="SERVICE",
            principal_id=worker_id,
            principal_active=registration.status == "ACTIVE",
            permissions=frozenset({"job:claim"}),
            resource_type="JOB",
            resource_id=str(job.id),
            resource_status=job.status,
            job_id=str(job.id),
            job_type=job.job_type,
            worker_registry_verified=True,
            job_lease_expires_at=job.locked_until,
        )
        decision = evaluate_and_record_policy(db, context)
        if decision.effect is DecisionEffect.DENY:
            db.commit()
            return None

        lease_token = uuid4()
        previous = job.status
        job.status = "RUNNING"
        job.attempt += 1
        job.lease_generation += 1
        job.lease_token = lease_token
        job.locked_by = worker_id
        job.locked_until = now + timedelta(seconds=lease_seconds)
        job.heartbeat_at = now
        job.started_at = job.started_at or now
        job.updated_at = now
        db.add(
            JobEvent(
                job_id=job.id,
                previous_status=previous,
                new_status="RUNNING",
                actor_type="SERVICE",
                actor_id=worker_id,
                message="Job claimed by an authenticated worker under a fenced lease.",
                metadata_json={
                    "lease_generation": job.lease_generation,
                    "attempt": job.attempt,
                    "lease_expires_at": job.locked_until.isoformat(),
                },
            )
        )
        record_audit_event(
            db,
            action="JOB_CLAIMED",
            result="SUCCESS",
            actor_type="SERVICE",
            resource_type="JOB",
            resource_id=job.id,
            metadata={
                "worker_id": worker_id,
                "lease_generation": job.lease_generation,
                "attempt": job.attempt,
            },
        )
        result = {
            "job_id": str(job.id),
            "lease_token": str(lease_token),
            "lease_generation": job.lease_generation,
            "attempt": job.attempt,
        }
        db.commit()
        return result


def _prepare_manifest(
    session_factory: sessionmaker[Session],
    *,
    claim: dict[str, Any],
    worker_id: str,
    worker_token: str,
) -> dict[str, Any]:
    now = utcnow()
    job_id = UUID(claim["job_id"])
    lease_token = UUID(claim["lease_token"])
    generation = int(claim["lease_generation"])

    with session_factory() as db:
        registration = _registered_worker(db, worker_id=worker_id, worker_token=worker_token)
        job = db.scalar(select(Job).where(Job.id == job_id).with_for_update())
        if job is None:
            raise WorkerLeaseError("Claimed job no longer exists")
        allowed_job_types = set(registration.allowed_job_types).intersection(_ALLOWED_JOB_TYPES)
        if job.job_type not in allowed_job_types:
            return _quarantine_invalid_job(
                db, job, worker_id=worker_id, generation=generation,
                code="WORKER_JOB_TYPE_NOT_ALLOWED",
                    message="The worker registration no longer allows this job type.",
            )
        if (
            job.status != "RUNNING"
            or job.locked_by != worker_id
            or job.lease_token != lease_token
            or job.lease_generation != generation
            or job.locked_until is None
            or _utc(job.locked_until) <= now
        ):
            raise WorkerLeaseError(
                "Worker lease is missing, expired, or fenced by a newer claim"
            )

        if (
            job.job_type not in _ALLOWED_JOB_TYPES
            or job.payload.get("handler") not in _ALLOWED_HANDLERS
        ):
            job.status = "NEEDS_REVIEW"
            job.last_error_code = "UNSUPPORTED_JOB_HANDLER"
            job.last_error_message = "Job type or handler is not registered in this gate."
            job.locked_by = None
            job.locked_until = None
            job.lease_token = None
            job.updated_at = now
            db.add(JobEvent(
                job_id=job.id, previous_status="RUNNING", new_status="NEEDS_REVIEW",
                actor_type="SERVICE", actor_id=worker_id,
                message="Unsupported job handler quarantined; nothing was executed.",
                metadata_json={"lease_generation": generation},
            ))
            record_audit_event(db, action="JOB_HANDLER_REJECTED", result="DENIED",
                actor_type="SERVICE", resource_type="JOB", resource_id=job.id,
                metadata={"worker_id": worker_id, "job_type": job.job_type})
            db.commit()
            return {"status": "NEEDS_REVIEW", "job_id": str(job.id),
                "reason": "UNSUPPORTED_JOB_HANDLER"}

        assessment = db.scalar(select(Assessment).where(Assessment.id == job.assessment_id))
        if (
            assessment is None
            or assessment.status != "QUEUED"
            or assessment.scope_snapshot_id is None
        ):
            return _quarantine_invalid_job(
                db, job, worker_id=worker_id, generation=generation,
                code="ASSESSMENT_STATE_INVALID",
                    message="Assessment must remain QUEUED with a snapshot.",
            )

        scope = db.scalar(select(Scope).where(Scope.id == assessment.scope_id))
        snapshot = db.scalar(
            select(ScopeSnapshot).where(
                ScopeSnapshot.id == assessment.scope_snapshot_id
            )
        )
        if scope is None or snapshot is None:
            return _quarantine_invalid_job(
                db, job, worker_id=worker_id, generation=generation,
                code="SCOPE_SNAPSHOT_MISSING", message="Scope or approved snapshot is missing.",
            )
        valid, errors = verify_snapshot(scope, snapshot)
        if (
            not valid
            or snapshot.id != assessment.scope_snapshot_id
            or job.payload.get("scope_snapshot_id") != str(snapshot.id)
        ):
            return _quarantine_invalid_job(
                db, job, worker_id=worker_id, generation=generation,
                code="SCOPE_SNAPSHOT_INVALID", message="Approved scope snapshot validation failed.",
                details=errors,
            )

        if job.payload.get("execution_enabled") is not False:
            return _quarantine_invalid_job(
                db, job, worker_id=worker_id, generation=generation,
                code="EXECUTION_NOT_DISABLED", message="Gate 5.3 accepts preparation-only jobs.",
            )

        manifest_json: dict[str, Any] = {
            "manifest_version": MANIFEST_VERSION,
            "job": {
                "id": str(job.id),
                "type": job.job_type,
                "attempt": job.attempt,
                "idempotency_key": job.idempotency_key,
            },
            "assessment": {
                "id": str(assessment.id),
                "scope_id": str(assessment.scope_id),
                "scope_snapshot_id": str(snapshot.id),
                "objective": assessment.objective,
            },
            "scope_snapshot": {
                "id": str(snapshot.id),
                "hash": snapshot.snapshot_hash,
                "policy_version": snapshot.policy_version,
                "content": snapshot.snapshot_json,
            },
            "worker": {
                "id": worker_id,
                "lease_generation": generation,
                "prepared_at": now.isoformat(),
            },
            "authorization": {
                "scope_snapshot_verified": True,
                "policy_version": POLICY_VERSION,
                "policy_hash": POLICY_HASH,
            },
            "execution": {
                "mode": "PREPARE_ONLY",
                "handler": "internal.noop",
                "tool_execution_enabled": False,
                "external_network_access": False,
                "allowed_tools": [],
                "allowed_destinations": [],
                "max_runtime_seconds": 30,
                "max_output_bytes": 65536,
                "sandbox_required_before_execution": True,
            },
        }
        # Re-check lease ownership immediately before persisting the manifest.
        # The job row remains locked throughout this transaction, preventing a
        # concurrent claimant from replacing the fencing generation.
        finalize_now = utcnow()
        if (
            job.status != "RUNNING"
            or job.locked_by != worker_id
            or job.lease_token != lease_token
            or job.lease_generation != generation
            or job.locked_until is None
            or _utc(job.locked_until) <= finalize_now
        ):
            raise WorkerLeaseError(
                "Worker lease expired or was fenced before manifest finalization"
            )

        manifest_hash = hashlib.sha256(_canonical_json(manifest_json).encode("utf-8")).hexdigest()
        manifest = ExecutionManifest(
            job_id=job.id,
            attempt=job.attempt,
            assessment_id=assessment.id,
            scope_snapshot_id=snapshot.id,
            worker_id=worker_id,
            lease_generation=generation,
            manifest_version=MANIFEST_VERSION,
            job_type=job.job_type,
            handler_name="internal.noop",
            policy_version=POLICY_VERSION,
            scope_snapshot_hash=snapshot.snapshot_hash,
            manifest_json=manifest_json,
            manifest_hash=manifest_hash,
        )
        db.add(manifest)
        db.flush()

        job.status = "NEEDS_REVIEW"
        job.locked_by = None
        job.locked_until = None
        job.lease_token = None
        job.heartbeat_at = now
        job.updated_at = now
        db.add(JobEvent(
            job_id=job.id,
            previous_status="RUNNING",
            new_status="NEEDS_REVIEW",
            actor_type="SERVICE",
            actor_id=worker_id,
            message="Execution manifest prepared. No tool or network action was executed.",
            metadata_json={
                "manifest_id": str(manifest.id),
                "manifest_hash": manifest_hash,
                "lease_generation": generation,
                "execution_enabled": False,
            },
        ))
        db.add(OutboxEvent(
            event_type="JOB_MANIFEST_PREPARED",
            aggregate_type="JOB",
            aggregate_id=job.id,
            payload={"job_id": str(job.id), "manifest_id": str(manifest.id),
                "manifest_hash": manifest_hash},
            status="PENDING",
        ))
        registration.last_seen_at = now
        record_audit_event(
            db,
            action="JOB_MANIFEST_PREPARED",
            result="SUCCESS",
            actor_type="SERVICE",
            resource_type="JOB",
            resource_id=job.id,
            metadata={
                "worker_id": worker_id,
                "manifest_id": str(manifest.id),
                "manifest_hash": manifest_hash,
                "scope_snapshot_id": str(snapshot.id),
                "execution_enabled": False,
            },
        )
        db.commit()
        return {
            "status": "NEEDS_REVIEW",
            "job_id": str(job.id),
            "manifest_id": str(manifest.id),
            "manifest_hash": manifest_hash,
            "manifest_hash_valid": verify_manifest_hash(manifest_json, manifest_hash),
            "execution_enabled": False,
        }


def _quarantine_invalid_job(
    db: Session,
    job: Job,
    *,
    worker_id: str,
    generation: int,
    code: str,
    message: str,
    details: list[dict[str, str]] | None = None,
) -> dict[str, Any]:
    now = utcnow()
    job.status = "NEEDS_REVIEW"
    job.last_error_code = code
    job.last_error_message = message
    job.locked_by = None
    job.locked_until = None
    job.lease_token = None
    job.updated_at = now
    db.add(JobEvent(
        job_id=job.id, previous_status="RUNNING", new_status="NEEDS_REVIEW",
        actor_type="SERVICE", actor_id=worker_id, message=message,
        metadata_json={"reason_code": code, "details": details or [],
            "lease_generation": generation},
    ))
    record_audit_event(
        db, action="JOB_MANIFEST_REJECTED", result="DENIED", actor_type="SERVICE",
        resource_type="JOB", resource_id=job.id,
        metadata={"worker_id": worker_id, "reason_code": code, "details": details or []},
    )
    db.commit()
    return {"status": "NEEDS_REVIEW", "job_id": str(job.id), "reason": code,
        "manifest_created": False}


def run_once(
    session_factory: sessionmaker[Session],
    *,
    worker_id: str,
    worker_token: str,
    lease_seconds: int = 60,
) -> dict[str, Any] | None:
    """Claim one approved internal job and prepare a non-executable manifest.

    This gate intentionally does not execute tools or perform network access.
    """
    if not worker_id or len(worker_id) > 150:
        raise ValueError("worker_id must be between 1 and 150 characters")
    if len(worker_token) < 32:
        raise ValueError("worker token must contain at least 32 characters")
    if not 15 <= lease_seconds <= 600:
        raise ValueError("lease_seconds must be between 15 and 600")

    _recover_expired_leases(
        session_factory, worker_id=worker_id, worker_token=worker_token
    )
    claim = _claim_one(
        session_factory, worker_id=worker_id, worker_token=worker_token,
        lease_seconds=lease_seconds,
    )
    if claim is None:
        return None
    return _prepare_manifest(
        session_factory, claim=claim, worker_id=worker_id, worker_token=worker_token
    )
