from __future__ import annotations

import hashlib
import json
from uuid import uuid4

from sqlalchemy import select

from app.core.crypto import hash_password
from app.models import Assessment, ExecutionManifest, Role, Scope, ScopeSnapshot, User, utcnow
from app.security.rbac import seed_rbac


def test_assessment_owner_can_read_verified_manifest_metadata(client, session_factory):
    now = utcnow()
    with session_factory() as db:
        seed_rbac(db)
        analyst_role = db.scalar(select(Role).where(Role.name == "ANALYST"))
        assert analyst_role is not None
        user = User(
            username="manifest_reader",
            email="manifest_reader@example.test",
            password_hash=hash_password("test-password-with-14-chars"),
            role_id=analyst_role.id,
            status="ACTIVE",
        )
        db.add(user)
        db.flush()
        scope_id = uuid4()
        snapshot_id = uuid4()
        assessment_id = uuid4()
        job_id = uuid4()
        scope = Scope(
            id=scope_id, owner_id=user.id, name="Manifest Read Scope", status="ACTIVE",
            version=1, created_at=now, updated_at=now,
        )
        snapshot_json = {
            "scope_id": str(scope_id),
            "scope_version": 1,
            "policy_version": "policy-v1",
            "valid_from": None,
            "valid_until": None,
            "targets": [],
        }
        snapshot_hash = hashlib.sha256(
            json.dumps(snapshot_json, sort_keys=True, separators=(",", ":"),
                ensure_ascii=False).encode("utf-8")
        ).hexdigest()
        snapshot = ScopeSnapshot(
            id=snapshot_id, scope_id=scope_id, scope_version=1, policy_version="policy-v1",
            snapshot_hash=snapshot_hash, snapshot_json=snapshot_json, approved_by=user.id,
            approved_at=now, created_at=now,
        )
        assessment = Assessment(
            id=assessment_id, scope_id=scope_id, scope_snapshot_id=snapshot_id,
            created_by=user.id,
                objective="Review a prepared internal manifest through the owner API.",
            status="QUEUED", version=1, created_at=now,
        )
        manifest_json = {
            "manifest_version": "cyberfusion-execution-manifest/1.0",
            "execution": {"tool_execution_enabled": False, "external_network_access": False},
        }
        manifest_hash = hashlib.sha256(
            json.dumps(manifest_json, sort_keys=True, separators=(",", ":"),
                ensure_ascii=False).encode("utf-8")
        ).hexdigest()
        manifest = ExecutionManifest(
            job_id=job_id, attempt=1, assessment_id=assessment_id, scope_snapshot_id=snapshot_id,
            worker_id="cyberfusion-worker-test", lease_generation=1,
            manifest_version="cyberfusion-execution-manifest/1.0", job_type="INTERNAL_NOOP",
            handler_name="internal.noop", policy_version="cyberfusion-policy/5.3.0",
            scope_snapshot_hash=snapshot_hash, manifest_json=manifest_json,
            manifest_hash=manifest_hash, created_at=now,
        )
        db.add_all([scope, snapshot, assessment, manifest])
        db.commit()

    login = client.post("/api/v1/auth/login", json={
        "username": "manifest_reader", "password": "test-password-with-14-chars",
    })
    assert login.status_code == 200, login.text
    response = client.get(f"/api/v1/assessments/{assessment_id}/manifests")
    assert response.status_code == 200, response.text
    body = response.json()
    assert len(body) == 1
    assert body[0]["job_id"] == str(job_id)
    assert body[0]["manifest_hash_valid"] is True
    assert body[0]["tool_execution_enabled"] is False
    assert body[0]["external_network_access"] is False
