from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Permission, Role

PERMISSIONS: dict[str, str] = {
    "scope:create": "Create a new scope",
    "scope:read:own": "Read scopes owned by the current user",
    "scope:read:any": "Read any scope",
    "scope:validate:own": "Validate a scope owned by the current user",
    "scope:approve:any": "Activate an approved scope",
    "scope:revoke:any": "Revoke an active scope",
    "audit:read:any": "Read audit events",
    "user:manage": "Manage users",
    "policy:manage": "Manage security policies",
    "assessment:create": "Create assessments against approved scopes",
    "assessment:read:own": "Read assessments created by the current user",
    "assessment:read:any": "Read any assessment",
    "assessment:validate:own": "Validate assessments created by the current user",
    "assessment:approve:any": "Approve assessments created by another user",
    "assessment:cancel:own": "Cancel assessments created by the current user",
    "assessment:cancel:any": "Cancel any assessment",
    "job:enqueue:own": "Enqueue approved internal jobs for owned assessments",
    "job:enqueue:any": "Enqueue approved internal jobs for any assessment",
}

ROLE_PERMISSIONS: dict[str, set[str]] = {
    "ADMIN": set(PERMISSIONS),
    "ANALYST": {
        "scope:create", "scope:read:own", "scope:validate:own",
        "assessment:create", "assessment:read:own", "assessment:validate:own",
        "assessment:cancel:own", "job:enqueue:own",
    },
    "AUDITOR": {
        "scope:read:any", "audit:read:any", "assessment:read:any",
    },
}

ROLE_DESCRIPTIONS = {
    "ADMIN": "System administrator; still subject to target Scope and execution Policy.",
    "ANALYST": (
        "Creates and reviews owned scopes and assessments; "
        "cannot approve assessments or execute tools."
    ),
    "AUDITOR": "Read-only access to scopes, assessments, and audit information.",
}


def seed_rbac(session: Session) -> None:
    permissions_by_key: dict[str, Permission] = {}
    for key, description in PERMISSIONS.items():
        permission = session.scalar(select(Permission).where(Permission.key == key))
        if permission is None:
            permission = Permission(key=key, description=description)
            session.add(permission)
        else:
            permission.description = description
        permissions_by_key[key] = permission

    for role_name, permission_keys in ROLE_PERMISSIONS.items():
        role = session.scalar(select(Role).where(Role.name == role_name))
        if role is None:
            role = Role(name=role_name, description=ROLE_DESCRIPTIONS[role_name])
            session.add(role)
            session.flush()
        else:
            role.description = ROLE_DESCRIPTIONS[role_name]
        role.permissions = [permissions_by_key[key] for key in sorted(permission_keys)]

    session.commit()
