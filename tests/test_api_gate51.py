from sqlalchemy import select

from app.core.crypto import hash_password
from app.models import AuditEvent, PolicyDecision, Role, ScopeSnapshot, User
from app.security.rbac import seed_rbac


def _create_user(session_factory, username: str, role_name: str) -> None:
    with session_factory() as db:
        seed_rbac(db)
        role = db.scalar(select(Role).where(Role.name == role_name))
        assert role is not None
        db.add(
            User(
                username=username,
                email=f"{username}@example.test",
                password_hash=hash_password("test-password-with-14-chars"),
                role_id=role.id,
                status="ACTIVE",
            )
        )
        db.commit()


def _login(client, username: str) -> str:
    response = client.post(
        "/api/v1/auth/login",
        json={"username": username, "password": "test-password-with-14-chars"},
    )
    assert response.status_code == 200, response.text
    return response.json()["csrf_token"]


def test_auth_session_cookie_and_csrf_protected_scope_creation(client, session_factory) -> None:
    _create_user(session_factory, "analyst01", "ANALYST")
    csrf = _login(client, "analyst01")

    me = client.get("/api/v1/auth/me")
    assert me.status_code == 200
    assert me.json()["user"]["username"] == "analyst01"
    cookie = client.cookies.get("cf_session")
    assert cookie

    payload = {
        "name": "Web Lab Scope",
        "description": "Isolated graduation lab target",
        "targets": [{"target": "10.20.30.40", "target_type": "IP"}],
    }
    no_csrf = client.post("/api/v1/scopes", json=payload)
    assert no_csrf.status_code == 403

    created = client.post("/api/v1/scopes", json=payload, headers={"X-CSRF-Token": csrf})
    assert created.status_code == 201, created.text
    assert created.json()["status"] == "DRAFT"
    assert created.json()["targets"][0]["canonical_target"] == "10.20.30.40"

    with session_factory() as db:
        events = db.scalars(select(AuditEvent)).all()
        assert any(event.action == "AUTH_LOGIN_SUCCEEDED" for event in events)
        assert any(event.action == "SCOPE_CREATED" for event in events)
        decisions = db.scalars(
            select(PolicyDecision).where(PolicyDecision.action == "scope.create")
        ).all()
        assert len(decisions) == 1
        assert decisions[0].effect == "ALLOW"
        assert decisions[0].reason_code == "POLICY_SATISFIED"
        assert len(decisions[0].policy_hash) == 64


def test_analyst_cannot_activate_scope(client, session_factory) -> None:
    _create_user(session_factory, "analyst02", "ANALYST")
    csrf = _login(client, "analyst02")
    created = client.post(
        "/api/v1/scopes",
        json={
            "name": "Activation Test",
            "targets": [{"target": "192.0.2.10", "target_type": "IP"}],
        },
        headers={"X-CSRF-Token": csrf},
    )
    assert created.status_code == 201
    scope_id = created.json()["id"]

    response = client.post(f"/api/v1/scopes/{scope_id}/activate", headers={"X-CSRF-Token": csrf})
    assert response.status_code == 403


def test_admin_activation_creates_immutable_snapshot(client, session_factory) -> None:
    _create_user(session_factory, "analyst_scope_owner", "ANALYST")
    _create_user(session_factory, "admin01", "ADMIN")
    analyst_csrf = _login(client, "analyst_scope_owner")
    created = client.post(
        "/api/v1/scopes",
        json={
            "name": "Admin Lab Scope",
            "targets": [
                {"target": "10.10.10.0/24", "target_type": "CIDR"},
                {"target": "https://app.lab.local/admin", "target_type": "URL"},
            ],
        },
        headers={"X-CSRF-Token": analyst_csrf},
    )
    assert created.status_code == 201, created.text
    scope_id = created.json()["id"]
    client.post("/api/v1/auth/logout", headers={"X-CSRF-Token": analyst_csrf})
    admin_csrf = _login(client, "admin01")

    activated = client.post(
        f"/api/v1/scopes/{scope_id}/activate", headers={"X-CSRF-Token": admin_csrf}
    )
    assert activated.status_code == 200, activated.text
    body = activated.json()
    assert body["status"] == "ACTIVE"
    assert len(body["snapshot_hash"]) == 64

    repeated_activation = client.post(
        f"/api/v1/scopes/{scope_id}/activate", headers={"X-CSRF-Token": admin_csrf}
    )
    assert repeated_activation.status_code == 409
    assert repeated_activation.json()["error"]["code"] == "SCOPE_ALREADY_ACTIVE"

    with session_factory() as db:
        snapshots = db.scalars(select(ScopeSnapshot)).all()
        assert len(snapshots) == 1
        assert snapshots[0].snapshot_hash == body["snapshot_hash"]
        assert len(snapshots[0].targets) == 2


def test_auditor_cannot_create_scope(client, session_factory) -> None:
    _create_user(session_factory, "auditor01", "AUDITOR")
    csrf = _login(client, "auditor01")
    response = client.post(
        "/api/v1/scopes",
        json={
            "name": "Forbidden",
            "targets": [{"target": "10.0.0.1", "target_type": "IP"}],
            "is_admin": True,
            "authorized": True,
            "policy_decision": "ALLOW",
            "role": "ADMIN",
        },
        headers={"X-CSRF-Token": csrf},
    )
    assert response.status_code == 403
    with session_factory() as db:
        denied_decision = db.scalar(
            select(PolicyDecision)
            .where(PolicyDecision.action == "scope.create", PolicyDecision.effect == "DENY")
            .order_by(PolicyDecision.evaluated_at.desc())
        )
        assert denied_decision is not None
        assert denied_decision.reason_code == "PERMISSION_MISSING"


def test_login_throttling_persists_and_returns_429(client, session_factory) -> None:
    _create_user(session_factory, "throttle01", "ANALYST")
    for attempt in range(5):
        response = client.post(
            "/api/v1/auth/login",
            json={"username": "throttle01", "password": f"wrong-password-{attempt}"},
        )
        assert response.status_code == 401
    blocked = client.post(
        "/api/v1/auth/login",
        json={"username": "throttle01", "password": "test-password-with-14-chars"},
    )
    assert blocked.status_code == 429
    assert blocked.headers.get("retry-after")


def test_auditor_can_read_scopes_but_cannot_create_them(client, session_factory) -> None:
    _create_user(session_factory, "analyst03", "ANALYST")
    _create_user(session_factory, "auditor02", "AUDITOR")

    analyst_csrf = _login(client, "analyst03")
    created = client.post(
        "/api/v1/scopes",
        json={
            "name": "Auditor Visibility",
            "targets": [{"target": "198.51.100.9", "target_type": "IP"}],
        },
        headers={"X-CSRF-Token": analyst_csrf},
    )
    assert created.status_code == 201

    client.post(
        "/api/v1/auth/logout",
        headers={"X-CSRF-Token": analyst_csrf},
    )
    auditor_csrf = _login(client, "auditor02")
    listed = client.get("/api/v1/scopes")
    assert listed.status_code == 200
    assert any(item["name"] == "Auditor Visibility" for item in listed.json())

    forbidden = client.post(
        "/api/v1/scopes",
        json={
            "name": "Auditor Cannot Create",
            "targets": [{"target": "198.51.100.10", "target_type": "IP"}],
        },
        headers={"X-CSRF-Token": auditor_csrf},
    )
    assert forbidden.status_code == 403


def test_error_responses_follow_standard_contract(client, session_factory) -> None:
    response = client.get("/api/v1/auth/me")
    assert response.status_code == 401
    error = response.json()["error"]
    assert error["code"] == "AUTH_INVALID"
    assert error["request_id"]

    _create_user(session_factory, "invalidscope", "ANALYST")
    csrf = _login(client, "invalidscope")
    invalid = client.post(
        "/api/v1/scopes",
        json={
            "name": "Invalid target",
            "targets": [{"target": "999.999.999.999", "target_type": "IP"}],
        },
        headers={"X-CSRF-Token": csrf},
    )
    assert invalid.status_code == 400
    assert invalid.json()["error"]["code"] == "INVALID_SCOPE_TARGET"
    assert invalid.json()["error"]["request_id"]


def test_scope_membership_is_logical_only_and_active_scope_required(
    client, session_factory
) -> None:
    _create_user(session_factory, "analyst_member", "ANALYST")
    _create_user(session_factory, "adminscope", "ADMIN")
    analyst_csrf = _login(client, "analyst_member")
    created = client.post(
        "/api/v1/scopes",
        json={
            "name": "Membership",
            "targets": [{"target": "10.30.0.0/24", "target_type": "CIDR"}],
        },
        headers={"X-CSRF-Token": analyst_csrf},
    )
    scope_id = created.json()["id"]

    draft_check = client.post(
        f"/api/v1/scopes/{scope_id}/check-target",
        json={"target": "10.30.0.5"},
        headers={"X-CSRF-Token": analyst_csrf},
    )
    assert draft_check.status_code == 200
    assert not draft_check.json()["allowed_by_logical_scope"]
    assert draft_check.json()["execution_authorized"] is False

    client.post("/api/v1/auth/logout", headers={"X-CSRF-Token": analyst_csrf})
    admin_csrf = _login(client, "adminscope")
    activated = client.post(
        f"/api/v1/scopes/{scope_id}/activate", headers={"X-CSRF-Token": admin_csrf}
    )
    assert activated.status_code == 200
    allowed = client.post(
        f"/api/v1/scopes/{scope_id}/check-target",
        json={"target": "10.30.0.5"},
        headers={"X-CSRF-Token": admin_csrf},
    )
    assert allowed.status_code == 200
    assert allowed.json()["allowed_by_logical_scope"] is True
    assert allowed.json()["execution_authorized"] is False

    outside = client.post(
        f"/api/v1/scopes/{scope_id}/check-target",
        json={"target": "10.31.0.5"},
        headers={"X-CSRF-Token": admin_csrf},
    )
    assert outside.status_code == 200
    assert outside.json()["allowed_by_logical_scope"] is False


def test_pdp_denies_cross_owner_scope_read_and_persists_decision(client, session_factory) -> None:
    _create_user(session_factory, "scope_owner_01", "ANALYST")
    _create_user(session_factory, "scope_other_01", "ANALYST")
    owner_csrf = _login(client, "scope_owner_01")
    created = client.post(
        "/api/v1/scopes",
        json={
            "name": "Private Scope",
            "targets": [{"target": "198.51.100.44", "target_type": "IP"}],
        },
        headers={"X-CSRF-Token": owner_csrf},
    )
    assert created.status_code == 201, created.text
    scope_id = created.json()["id"]

    client.post("/api/v1/auth/logout", headers={"X-CSRF-Token": owner_csrf})
    _login(client, "scope_other_01")
    response = client.get(f"/api/v1/scopes/{scope_id}")
    assert response.status_code == 404
    assert response.json()["error"]["code"] == "RESOURCE_NOT_FOUND"

    with session_factory() as db:
        denial = db.scalar(
            select(PolicyDecision)
            .where(PolicyDecision.action == "scope.read", PolicyDecision.effect == "DENY")
            .order_by(PolicyDecision.evaluated_at.desc())
        )
        assert denial is not None
        assert denial.reason_code == "RESOURCE_ACCESS_DENIED"
        assert denial.resource_id == scope_id


def test_logout_revokes_server_side_session(client, session_factory) -> None:
    _create_user(session_factory, "logoutuser", "ANALYST")
    csrf = _login(client, "logoutuser")
    response = client.post("/api/v1/auth/logout", headers={"X-CSRF-Token": csrf})
    assert response.status_code == 200
    me = client.get("/api/v1/auth/me")
    assert me.status_code == 401


def test_scope_creator_cannot_approve_own_scope(client, session_factory) -> None:
    _create_user(session_factory, "admin_creator", "ADMIN")
    csrf = _login(client, "admin_creator")
    created = client.post(
        "/api/v1/scopes",
        json={"name": "Self Approval", "targets": [{"target": "203.0.113.8", "target_type": "IP"}]},
        headers={"X-CSRF-Token": csrf},
    )
    assert created.status_code == 201
    scope_id = created.json()["id"]
    response = client.post(
        f"/api/v1/scopes/{scope_id}/activate",
        headers={"X-CSRF-Token": csrf},
    )
    assert response.status_code == 403
    assert response.json()["error"]["code"] == "SCOPE_SELF_APPROVAL_NOT_ALLOWED"

    with session_factory() as db:
        assert db.scalars(select(ScopeSnapshot)).all() == []
        events = db.scalars(select(AuditEvent)).all()
        assert any(event.action == "SCOPE_ACTIVATION_DENIED" for event in events)
        decisions = db.scalars(
            select(PolicyDecision).where(PolicyDecision.action == "scope.approve")
        ).all()
        assert len(decisions) == 1
        assert decisions[0].effect == "DENY"
        assert decisions[0].reason_code == "SEPARATION_OF_DUTIES_VIOLATION"


def test_not_found_and_validation_errors_use_safe_envelope(client, session_factory) -> None:
    from uuid import uuid4

    _create_user(session_factory, "error_contract_user", "ANALYST")
    csrf = _login(client, "error_contract_user")

    missing = client.get(f"/api/v1/scopes/{uuid4()}")
    assert missing.status_code == 404
    assert missing.json()["error"]["code"] == "RESOURCE_NOT_FOUND"
    assert missing.json()["error"]["request_id"]

    invalid = client.post(
        "/api/v1/scopes",
        json={"name": "x", "targets": []},
        headers={"X-CSRF-Token": csrf},
    )
    assert invalid.status_code == 422
    assert invalid.json()["error"]["code"] == "VALIDATION_ERROR"
    serialized = str(invalid.json())
    assert "error_contract_user" not in serialized


def test_login_rejects_foreign_origin_and_records_audit(client, session_factory) -> None:
    from sqlalchemy import select

    from app.models import AuditEvent

    for origin in ("https://attacker.example", "http://["):
        response = client.post(
            "/api/v1/auth/login",
            json={"username": "nobody", "password": "not-a-real-password"},
            headers={"Origin": origin},
        )
        assert response.status_code == 403
        assert response.json()["error"]["code"] == "AUTH_FORBIDDEN"

    with session_factory() as db:
        events = db.scalars(
            select(AuditEvent).where(AuditEvent.action == "AUTH_LOGIN_ORIGIN_DENIED")
        ).all()
        assert len(events) == 2
        assert all(event.result == "DENIED" for event in events)


def test_invalid_request_id_is_replaced_with_server_generated_uuid(client) -> None:
    import uuid

    response = client.get("/health/live", headers={"X-Request-ID": "not-a-uuid"})
    assert response.status_code == 200
    uuid.UUID(response.headers["X-Request-ID"])


def test_audit_api_uses_pdp_and_records_allow_and_deny(client, session_factory) -> None:
    _create_user(session_factory, "audit_analyst", "ANALYST")
    _create_user(session_factory, "audit_admin", "ADMIN")

    analyst_csrf = _login(client, "audit_analyst")
    denied = client.get("/api/v1/audit/events")
    assert denied.status_code == 403

    with session_factory() as db:
        denial = db.scalar(
            select(PolicyDecision)
            .where(PolicyDecision.action == "audit.events.read", PolicyDecision.effect == "DENY")
            .order_by(PolicyDecision.evaluated_at.desc())
        )
        assert denial is not None
        assert denial.reason_code == "PERMISSION_MISSING"

    client.post("/api/v1/auth/logout", headers={"X-CSRF-Token": analyst_csrf})
    _login(client, "audit_admin")
    allowed = client.get("/api/v1/audit/events")
    assert allowed.status_code == 200, allowed.text

    with session_factory() as db:
        allow_decision = db.scalar(
            select(PolicyDecision)
            .where(PolicyDecision.action == "audit.events.read", PolicyDecision.effect == "ALLOW")
            .order_by(PolicyDecision.evaluated_at.desc())
        )
        assert allow_decision is not None
        assert allow_decision.reason_code == "POLICY_SATISFIED"
        assert allow_decision.request_id is not None
