from uuid import UUID

from sqlalchemy import select

from app.core.crypto import hash_password
from app.models import (
    Assessment,
    AuditEvent,
    Job,
    JobEvent,
    OutboxEvent,
    PolicyDecision,
    Role,
    User,
)
from app.security.rbac import seed_rbac


def _create_user(session_factory, username: str, role_name: str) -> None:
    with session_factory() as db:
        seed_rbac(db)
        role = db.scalar(select(Role).where(Role.name == role_name))
        assert role is not None
        db.add(User(username=username, email=f"{username}@example.test",
                    password_hash=hash_password("test-password-with-14-chars"),
                    role_id=role.id, status="ACTIVE"))
        db.commit()


def _login(client, username: str) -> str:
    response = client.post("/api/v1/auth/login", json={
        "username": username, "password": "test-password-with-14-chars"})
    assert response.status_code == 200, response.text
    return response.json()["csrf_token"]


def _approved_scope(client, session_factory) -> str:
    _create_user(session_factory, "assess_analyst", "ANALYST")
    _create_user(session_factory, "assess_admin", "ADMIN")
    analyst_csrf = _login(client, "assess_analyst")
    created = client.post("/api/v1/scopes", json={
        "name": "Assessment Approved Lab",
        "targets": [{"target": "192.0.2.10", "target_type": "IP"}],
    }, headers={"X-CSRF-Token": analyst_csrf})
    assert created.status_code == 201, created.text
    scope_id = created.json()["id"]
    client.post("/api/v1/auth/logout", headers={"X-CSRF-Token": analyst_csrf})
    admin_csrf = _login(client, "assess_admin")
    activated = client.post(
        f"/api/v1/scopes/{scope_id}/activate",
        headers={"X-CSRF-Token": admin_csrf},
    )
    assert activated.status_code == 200, activated.text
    client.post("/api/v1/auth/logout", headers={"X-CSRF-Token": admin_csrf})
    return scope_id


def test_assessment_lifecycle_and_internal_queue(client, session_factory):
    scope_id = _approved_scope(client, session_factory)
    analyst_csrf = _login(client, "assess_analyst")

    created = client.post("/api/v1/assessments", json={
        "scope_id": scope_id,
        "objective": "Validate the assessment workflow within the approved lab scope.",
    }, headers={"X-CSRF-Token": analyst_csrf})
    assert created.status_code == 201, created.text
    assessment = created.json()
    assert assessment["status"] == "DRAFT"
    assert assessment["scope_snapshot_id"]

    validated = client.post(f"/api/v1/assessments/{assessment['id']}/validate",
        headers={"X-CSRF-Token": analyst_csrf})
    assert validated.status_code == 200, validated.text
    assert validated.json()["valid"] is True
    assert validated.json()["status"] == "VALIDATED"
    client.post("/api/v1/auth/logout", headers={"X-CSRF-Token": analyst_csrf})

    admin_csrf = _login(client, "assess_admin")
    approved = client.post(f"/api/v1/assessments/{assessment['id']}/approve",
        headers={"X-CSRF-Token": admin_csrf})
    assert approved.status_code == 200, approved.text
    assert approved.json()["status"] == "APPROVED"
    client.post("/api/v1/auth/logout", headers={"X-CSRF-Token": admin_csrf})

    analyst_csrf = _login(client, "assess_analyst")
    enqueued = client.post(f"/api/v1/assessments/{assessment['id']}/enqueue", json={
        "idempotency_key": "assess-queue-test-0001",
    }, headers={"X-CSRF-Token": analyst_csrf})
    assert enqueued.status_code == 200, enqueued.text
    body = enqueued.json()
    assert body["assessment_status"] == "QUEUED"
    assert body["job"]["job_type"] == "INTERNAL_NOOP"
    assert body["job"]["status"] == "QUEUED"
    assert body["idempotent_replay"] is False

    replay = client.post(f"/api/v1/assessments/{assessment['id']}/enqueue", json={
        "idempotency_key": "assess-queue-test-0001",
    }, headers={"X-CSRF-Token": analyst_csrf})
    assert replay.status_code == 200, replay.text
    assert replay.json()["idempotent_replay"] is True
    assert replay.json()["job"]["id"] == body["job"]["id"]

    jobs = client.get(f"/api/v1/assessments/{assessment['id']}/jobs")
    assert jobs.status_code == 200, jobs.text
    assert len(jobs.json()) == 1

    with session_factory() as db:
        row = db.get(Assessment, UUID(assessment["id"]))
        assert row is not None and row.status == "QUEUED"
        assert len(db.scalars(select(Job).where(Job.assessment_id == row.id)).all()) == 1
        assert len(db.scalars(select(JobEvent)).all()) == 1
        assert len(db.scalars(select(OutboxEvent)).all()) == 1
        assert (
            db.scalar(select(PolicyDecision).where(PolicyDecision.action == "job.enqueue"))
            is not None
        )
        assert (
            db.scalar(
                select(AuditEvent).where(AuditEvent.action == "ASSESSMENT_JOB_ENQUEUED")
            )
            is not None
        )


def test_assessment_approval_requires_another_user(client, session_factory):
    scope_id = _approved_scope(client, session_factory)
    _create_user(session_factory, "assess_admin_second", "ADMIN")

    # The first ADMIN creates and validates the assessment. Because ADMIN also
    # has approval permission, a 403 on self-approval proves the PDP SoD rule,
    # not merely an RBAC permission denial.
    admin_csrf = _login(client, "assess_admin")
    created = client.post("/api/v1/assessments", json={
        "scope_id": scope_id,
        "objective": "Confirm independent assessment approval behavior.",
    }, headers={"X-CSRF-Token": admin_csrf})
    assert created.status_code == 201, created.text
    assessment_id = created.json()["id"]
    validated = client.post(f"/api/v1/assessments/{assessment_id}/validate",
        headers={"X-CSRF-Token": admin_csrf})
    assert validated.status_code == 200, validated.text
    self_approval = client.post(f"/api/v1/assessments/{assessment_id}/approve",
        headers={"X-CSRF-Token": admin_csrf})
    assert self_approval.status_code == 403
    assert self_approval.json()["error"]["message"].endswith("SEPARATION_OF_DUTIES_VIOLATION")

    client.post("/api/v1/auth/logout", headers={"X-CSRF-Token": admin_csrf})
    second_admin_csrf = _login(client, "assess_admin_second")
    independent_approval = client.post(
        f"/api/v1/assessments/{assessment_id}/approve",
        headers={"X-CSRF-Token": second_admin_csrf},
    )
    assert independent_approval.status_code == 200, independent_approval.text
    assert independent_approval.json()["status"] == "APPROVED"


def test_assessment_requires_active_approved_scope(client, session_factory):
    _create_user(session_factory, "scope_only_analyst", "ANALYST")
    csrf = _login(client, "scope_only_analyst")
    scope = client.post("/api/v1/scopes", json={
        "name": "Draft Scope Cannot Be Assessed",
        "targets": [{"target": "198.51.100.20", "target_type": "IP"}],
    }, headers={"X-CSRF-Token": csrf})
    response = client.post("/api/v1/assessments", json={
        "scope_id": scope.json()["id"],
        "objective": "This must fail because scope is only a draft.",
    }, headers={"X-CSRF-Token": csrf})
    assert response.status_code == 409
    assert response.json()["error"]["details"] == {} or (
        response.json()["error"]["code"] == "REQUEST_REJECTED"
    )
