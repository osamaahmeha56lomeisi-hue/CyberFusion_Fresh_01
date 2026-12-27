from __future__ import annotations

from dataclasses import replace
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.api.deps import (
    Principal,
    require_any_permissions,
    require_csrf,
    require_permissions,
)
from app.db.session import get_db
from app.models import (
    Assessment,
    ExecutionManifest,
    Job,
    JobEvent,
    OutboxEvent,
    ScopeSnapshot,
    utcnow,
)
from app.schemas.assessments import (
    AssessmentApprovalResponse,
    AssessmentCreate,
    AssessmentEnqueueResponse,
    AssessmentRead,
    AssessmentValidationResponse,
    ExecutionManifestRead,
    JobEnqueueRequest,
    JobRead,
)
from app.security.policy import DecisionEffect, PolicyContext
from app.services.audit import record_audit_event
from app.services.assessments import (
    create_assessment,
    get_latest_snapshot,
    load_scope_with_targets,
    validate_assessment_record,
    verify_snapshot,
)
from app.services.policy import evaluate_and_record_policy
from app.worker.supervisor import verify_manifest_hash

router = APIRouter(prefix="/api/v1/assessments", tags=["assessments"])

_TERMINAL = {"COMPLETED", "PARTIAL", "FAILED", "CANCELLED"}
_CANCELLABLE = {"DRAFT", "VALIDATED", "APPROVED", "QUEUED"}


def _load_assessment(db: Session, assessment_id: UUID, *, lock: bool = False) -> Assessment:
    statement = select(Assessment).where(Assessment.id == assessment_id)
    if lock:
        statement = statement.with_for_update()
    row = db.scalar(statement)
    if row is None:
        raise HTTPException(status_code=404, detail="Assessment not found")
    return row


def _context(
    action: str, principal: Principal, request: Request, assessment: Assessment | None = None,
) -> PolicyContext:
    return PolicyContext(
        action=action,
        principal_type="USER",
        principal_id=str(principal.user.id),
        principal_active=principal.user.status == "ACTIVE",
        permissions=principal.permissions,
        resource_type="ASSESSMENT" if assessment else None,
        resource_id=str(assessment.id) if assessment else None,
        resource_owner_id=str(assessment.created_by) if assessment else None,
        resource_status=assessment.status if assessment else None,
        assessment_id=str(assessment.id) if assessment else None,
        assessment_owner_id=str(assessment.created_by) if assessment else None,
        assessment_status=assessment.status if assessment else None,
        assessment_scope_id=str(assessment.scope_id) if assessment else None,
        assessment_snapshot_id=(
            str(assessment.scope_snapshot_id)
            if assessment and assessment.scope_snapshot_id
            else None
        ),
        request_id=getattr(request.state, "request_id", None),
    )


def _decide(db: Session, context: PolicyContext) -> None:
    decision = evaluate_and_record_policy(db, context)
    if decision.effect is DecisionEffect.DENY:
        db.commit()
        raise HTTPException(status_code=403, detail=f"Policy denied: {decision.reason_code.value}")


def _record_rejected(db: Session, *, action: str, principal: Principal, request: Request,
                     assessment: Assessment, code: str) -> None:
    record_audit_event(
        db,
        action=action,
        result="DENIED",
        actor_type="USER",
        actor_user_id=principal.user.id,
        ip_address=request.client.host if request.client else None,
        request_id=getattr(request.state, "request_id", None),
        resource_type="ASSESSMENT",
        resource_id=assessment.id,
        metadata={"reason_code": code},
    )
    db.commit()


@router.post("", response_model=AssessmentRead, status_code=status.HTTP_201_CREATED)
def create_assessment_route(
    payload: AssessmentCreate,
    request: Request,
    principal: Principal = Depends(require_permissions("assessment:create",
        policy_action="assessment.create")),
    _csrf: Principal = Depends(require_csrf),
    db: Session = Depends(get_db),
) -> AssessmentRead:
    scope = load_scope_with_targets(db, payload.scope_id)
    if scope is None:
        raise HTTPException(status_code=404, detail="Scope not found")
    if scope.owner_id != principal.user.id and "scope:read:any" not in principal.permissions:
        raise HTTPException(status_code=404, detail="Scope not found")
    snapshot = get_latest_snapshot(db, scope.id)
    valid, errors = verify_snapshot(scope, snapshot)
    context = PolicyContext(
        action="assessment.create", principal_type="USER", principal_id=str(principal.user.id),
        principal_active=principal.user.status == "ACTIVE", permissions=principal.permissions,
        resource_type="SCOPE", resource_id=str(scope.id), resource_owner_id=str(scope.owner_id),
        resource_status=scope.status, request_id=getattr(request.state, "request_id", None),
    )
    _decide(db, context)
    if not valid or snapshot is None:
        record_audit_event(db, action="ASSESSMENT_CREATION_REJECTED", result="DENIED",
            actor_type="USER", actor_user_id=principal.user.id,
            resource_type="SCOPE", resource_id=scope.id,
            request_id=getattr(request.state, "request_id", None),
            metadata={"errors": errors})
        db.commit()
        raise HTTPException(status_code=409, detail={"code": "APPROVED_SCOPE_REQUIRED",
            "errors": errors})
    assessment = create_assessment(db, scope=scope, snapshot=snapshot,
        created_by=principal.user.id, objective=payload.objective)
    record_audit_event(db, action="ASSESSMENT_CREATED", result="SUCCESS", actor_type="USER",
        actor_user_id=principal.user.id, ip_address=request.client.host if request.client else None,
        resource_type="ASSESSMENT", resource_id=assessment.id,
        request_id=getattr(request.state, "request_id", None),
        metadata={"scope_id": str(scope.id), "scope_snapshot_id": str(snapshot.id)})
    db.commit()
    db.refresh(assessment)
    return AssessmentRead.model_validate(assessment)


@router.get("", response_model=list[AssessmentRead])
def list_assessments(
    request: Request,
    limit: int = Query(default=50, ge=1, le=200),
    principal: Principal = Depends(require_any_permissions(
        "assessment:read:own", "assessment:read:any", policy_action="assessment.list")),
    db: Session = Depends(get_db),
) -> list[AssessmentRead]:
    _decide(db, PolicyContext(action="assessment.list", principal_type="USER",
        principal_id=str(principal.user.id), principal_active=principal.user.status == "ACTIVE",
        permissions=principal.permissions, request_id=getattr(request.state, "request_id", None)))
    query = select(Assessment).order_by(Assessment.created_at.desc()).limit(limit)
    if "assessment:read:any" not in principal.permissions:
        query = query.where(Assessment.created_by == principal.user.id)
    rows = db.scalars(query).all()
    db.commit()
    return [AssessmentRead.model_validate(row) for row in rows]


@router.get("/{assessment_id}", response_model=AssessmentRead)
def get_assessment(
    assessment_id: UUID, request: Request,
    principal: Principal = Depends(require_any_permissions(
        "assessment:read:own", "assessment:read:any", policy_action="assessment.read")),
    db: Session = Depends(get_db),
) -> AssessmentRead:
    assessment = _load_assessment(db, assessment_id)
    _decide(db, _context("assessment.read", principal, request, assessment))
    db.commit()
    return AssessmentRead.model_validate(assessment)


@router.post("/{assessment_id}/validate", response_model=AssessmentValidationResponse)
def validate_assessment_route(
    assessment_id: UUID, request: Request,
    principal: Principal = Depends(require_permissions(
        "assessment:validate:own", policy_action="assessment.validate")),
    _csrf: Principal = Depends(require_csrf),
    db: Session = Depends(get_db),
) -> AssessmentValidationResponse:
    assessment = _load_assessment(db, assessment_id, lock=True)
    _decide(db, _context("assessment.validate", principal, request, assessment))
    valid, errors, snapshot_verified = validate_assessment_record(db, assessment)
    if not valid:
        _record_rejected(db, action="ASSESSMENT_VALIDATION_FAILED", principal=principal,
                         request=request, assessment=assessment,
                             code="ASSESSMENT_VALIDATION_FAILED")
        return AssessmentValidationResponse(assessment_id=assessment.id, valid=False,
            status=assessment.status, errors=errors, snapshot_verified=snapshot_verified)
    assessment.status = "VALIDATED"
    assessment.version += 1
    record_audit_event(db, action="ASSESSMENT_VALIDATED", result="SUCCESS", actor_type="USER",
        actor_user_id=principal.user.id, ip_address=request.client.host if request.client else None,
        resource_type="ASSESSMENT", resource_id=assessment.id,
        request_id=getattr(request.state, "request_id", None),
        metadata={"scope_snapshot_id": str(assessment.scope_snapshot_id)})
    db.commit()
    return AssessmentValidationResponse(assessment_id=assessment.id, valid=True,
        status=assessment.status, errors=[], snapshot_verified=True)


@router.post("/{assessment_id}/approve", response_model=AssessmentApprovalResponse)
def approve_assessment_route(
    assessment_id: UUID, request: Request,
    principal: Principal = Depends(require_permissions(
        "assessment:approve:any", policy_action="assessment.approve")),
    _csrf: Principal = Depends(require_csrf),
    db: Session = Depends(get_db),
) -> AssessmentApprovalResponse:
    assessment = _load_assessment(db, assessment_id, lock=True)
    decision = evaluate_and_record_policy(db, _context("assessment.approve", principal, request,
        assessment))
    if decision.effect is DecisionEffect.DENY:
        _record_rejected(db, action="ASSESSMENT_APPROVAL_DENIED", principal=principal,
                         request=request, assessment=assessment, code=decision.reason_code.value)
        raise HTTPException(status_code=403, detail=f"Policy denied: {decision.reason_code.value}")
    valid, errors, snapshot_verified = validate_assessment_record(db, assessment)
    if not valid:
        _record_rejected(db, action="ASSESSMENT_APPROVAL_DENIED", principal=principal,
                         request=request, assessment=assessment,
                             code="ASSESSMENT_VALIDATION_FAILED")
        raise HTTPException(status_code=409, detail={"code": "ASSESSMENT_VALIDATION_FAILED",
            "errors": errors})
    now = utcnow()
    assessment.status = "APPROVED"
    assessment.approved_by = principal.user.id
    assessment.approved_at = now
    assessment.version += 1
    record_audit_event(db, action="ASSESSMENT_APPROVED", result="SUCCESS", actor_type="USER",
        actor_user_id=principal.user.id, ip_address=request.client.host if request.client else None,
        resource_type="ASSESSMENT", resource_id=assessment.id,
        request_id=getattr(request.state, "request_id", None),
        metadata={"scope_snapshot_id": str(assessment.scope_snapshot_id),
            "snapshot_verified": snapshot_verified})
    db.commit()
    return AssessmentApprovalResponse(assessment_id=assessment.id, status=assessment.status,
        approved_by=assessment.approved_by, approved_at=assessment.approved_at,
        scope_snapshot_id=assessment.scope_snapshot_id)


@router.post("/{assessment_id}/enqueue", response_model=AssessmentEnqueueResponse)
def enqueue_assessment_route(
    assessment_id: UUID, payload: JobEnqueueRequest, request: Request,
    principal: Principal = Depends(require_any_permissions(
        "job:enqueue:own", "job:enqueue:any", policy_action="job.enqueue")),
    _csrf: Principal = Depends(require_csrf),
    db: Session = Depends(get_db),
) -> AssessmentEnqueueResponse:
    assessment = _load_assessment(db, assessment_id, lock=True)
    # Idempotent retry is a read of the already-created logical operation, not
    # a second enqueue. Resolve it before evaluating the APPROVED-only enqueue rule.
    existing = db.scalar(select(Job).where(Job.idempotency_key == payload.idempotency_key))
    if existing is not None:
        if existing.assessment_id != assessment.id or existing.job_type != "INTERNAL_NOOP":
            raise HTTPException(status_code=409,
                detail="Idempotency key is already used by another operation")
        if (
            assessment.created_by != principal.user.id
            and "job:enqueue:any" not in principal.permissions
        ):
            raise HTTPException(status_code=404, detail="Assessment not found")
        record_audit_event(db, action="ASSESSMENT_JOB_ENQUEUE_REPLAYED", result="SUCCESS",
            actor_type="USER", actor_user_id=principal.user.id,
            resource_type="ASSESSMENT", resource_id=assessment.id,
            request_id=getattr(request.state, "request_id", None),
            metadata={"job_id": str(existing.id), "idempotency_key_reused": True})
        db.commit()
        return AssessmentEnqueueResponse(assessment_id=assessment.id,
            assessment_status=assessment.status, job=JobRead.model_validate(existing),
                idempotent_replay=True)
    scope = load_scope_with_targets(db, assessment.scope_id)
    snapshot = db.get(ScopeSnapshot,
        assessment.scope_snapshot_id) if assessment.scope_snapshot_id else None
    context = _context("job.enqueue", principal, request, assessment)
    context = replace(
        context,
        scope_snapshot_id=str(snapshot.id) if snapshot else None,
        snapshot_scope_id=str(snapshot.scope_id) if snapshot else None,
        job_type="INTERNAL_NOOP",
    )
    decision = evaluate_and_record_policy(db, context)
    if decision.effect is DecisionEffect.DENY:
        db.commit()
        raise HTTPException(status_code=403, detail=f"Policy denied: {decision.reason_code.value}")
    valid, errors = verify_snapshot(scope, snapshot) if scope else (False,
        [{"code": "SCOPE_NOT_FOUND", "message": "Scope not found"}])
    if not valid:
        db.commit()
        raise HTTPException(status_code=409, detail={"code": "APPROVED_SCOPE_REQUIRED",
            "errors": errors})
    if assessment.status != "APPROVED":
        db.commit()
        raise HTTPException(status_code=409, detail="Assessment must be APPROVED before enqueue")
    now = utcnow()
    job = Job(
        assessment_id=assessment.id, job_type="INTERNAL_NOOP", status="QUEUED", priority=100,
        idempotency_key=payload.idempotency_key,
        payload={"handler": "internal.noop", "purpose": "assessment_queue_lifecycle_check",
                 "execution_enabled": False, "scope_snapshot_id": str(snapshot.id)},
        attempt=0, max_attempts=1, available_at=now,
    )
    db.add(job)
    db.flush()
    db.add(JobEvent(job_id=job.id, previous_status=None, new_status="QUEUED",
        actor_type="USER", actor_id=str(principal.user.id),
            message="Job enqueued; execution is disabled in Gate 5.2.2",
        metadata_json={"assessment_id": str(assessment.id), "job_type": "INTERNAL_NOOP"}))
    db.add(OutboxEvent(event_type="ASSESSMENT_JOB_QUEUED", aggregate_type="ASSESSMENT",
        aggregate_id=assessment.id, payload={"assessment_id": str(assessment.id),
            "job_id": str(job.id),
        "job_type": job.job_type, "scope_snapshot_id": str(snapshot.id)}, status="PENDING"))
    assessment.status = "QUEUED"
    assessment.version += 1
    record_audit_event(db, action="ASSESSMENT_JOB_ENQUEUED", result="SUCCESS", actor_type="USER",
        actor_user_id=principal.user.id, ip_address=request.client.host if request.client else None,
        resource_type="ASSESSMENT", resource_id=assessment.id,
        request_id=getattr(request.state, "request_id", None),
        metadata={"job_id": str(job.id), "job_type": job.job_type, "execution_enabled": False})
    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        existing = db.scalar(select(Job).where(Job.idempotency_key == payload.idempotency_key))
        if existing is None or existing.assessment_id != assessment.id:
            raise HTTPException(status_code=409, detail="Idempotency conflict") from exc
        return AssessmentEnqueueResponse(assessment_id=assessment.id,
            assessment_status="QUEUED", job=JobRead.model_validate(existing),
                idempotent_replay=True)
    db.refresh(job)
    return AssessmentEnqueueResponse(assessment_id=assessment.id,
        assessment_status=assessment.status, job=JobRead.model_validate(job),
            idempotent_replay=False)




@router.get("/{assessment_id}/manifests", response_model=list[ExecutionManifestRead])
def list_assessment_manifests(
    assessment_id: UUID,
    request: Request,
    principal: Principal = Depends(require_any_permissions(
        "assessment:read:own", "assessment:read:any", policy_action="assessment.read")),
    db: Session = Depends(get_db),
) -> list[ExecutionManifestRead]:
    assessment = _load_assessment(db, assessment_id)
    _decide(db, _context("assessment.read", principal, request, assessment))
    rows = db.scalars(
        select(ExecutionManifest)
        .where(ExecutionManifest.assessment_id == assessment.id)
        .order_by(ExecutionManifest.attempt.asc())
    ).all()
    db.commit()
    result: list[ExecutionManifestRead] = []
    for row in rows:
        execution = row.manifest_json.get("execution", {})
        result.append(ExecutionManifestRead(
            id=row.id,
            job_id=row.job_id,
            attempt=row.attempt,
            worker_id=row.worker_id,
            lease_generation=row.lease_generation,
            manifest_version=row.manifest_version,
            job_type=row.job_type,
            handler_name=row.handler_name,
            scope_snapshot_id=row.scope_snapshot_id,
            scope_snapshot_hash=row.scope_snapshot_hash,
            manifest_hash=row.manifest_hash,
            manifest_hash_valid=verify_manifest_hash(row.manifest_json, row.manifest_hash),
            tool_execution_enabled=bool(execution.get("tool_execution_enabled", True)),
            external_network_access=bool(execution.get("external_network_access", True)),
            created_at=row.created_at,
        ))
    return result


@router.get("/{assessment_id}/jobs", response_model=list[JobRead])
def list_assessment_jobs(
    assessment_id: UUID, request: Request,
    principal: Principal = Depends(require_any_permissions(
        "assessment:read:own", "assessment:read:any", policy_action="assessment.read")),
    db: Session = Depends(get_db),
) -> list[JobRead]:
    assessment = _load_assessment(db, assessment_id)
    _decide(db, _context("assessment.read", principal, request, assessment))
    jobs = db.scalars(
        select(Job)
        .where(Job.assessment_id == assessment.id)
        .order_by(Job.created_at.asc())
    ).all()
    db.commit()
    return [JobRead.model_validate(job) for job in jobs]


@router.post("/{assessment_id}/cancel", response_model=AssessmentRead)
def cancel_assessment_route(
    assessment_id: UUID, request: Request,
    principal: Principal = Depends(require_any_permissions(
        "assessment:cancel:own", "assessment:cancel:any", policy_action="assessment.cancel")),
    _csrf: Principal = Depends(require_csrf),
    db: Session = Depends(get_db),
) -> AssessmentRead:
    assessment = _load_assessment(db, assessment_id, lock=True)
    _decide(db, _context("assessment.cancel", principal, request, assessment))
    if assessment.status not in _CANCELLABLE:
        db.commit()
        raise HTTPException(status_code=409,
            detail="Assessment cannot be cancelled in its current state")
    jobs = db.scalars(select(Job).where(Job.assessment_id == assessment.id).with_for_update()).all()
    if any(job.status == "RUNNING" for job in jobs):
        db.commit()
        raise HTTPException(status_code=409,
            detail="A running job requires the worker cancellation protocol")
    for job in jobs:
        if job.status in {"QUEUED", "PENDING", "RETRY_WAIT"}:
            previous = job.status
            job.status = "CANCELLED"
            job.completed_at = utcnow()
            job.updated_at = utcnow()
            db.add(JobEvent(job_id=job.id, previous_status=previous, new_status="CANCELLED",
                actor_type="USER", actor_id=str(principal.user.id),
                    message="Cancelled with parent assessment"))
    assessment.status = "CANCELLED"
    assessment.finished_at = utcnow()
    assessment.version += 1
    record_audit_event(db, action="ASSESSMENT_CANCELLED", result="SUCCESS", actor_type="USER",
        actor_user_id=principal.user.id, ip_address=request.client.host if request.client else None,
        resource_type="ASSESSMENT", resource_id=assessment.id,
        request_id=getattr(request.state, "request_id", None))
    db.commit()
    db.refresh(assessment)
    return AssessmentRead.model_validate(assessment)
