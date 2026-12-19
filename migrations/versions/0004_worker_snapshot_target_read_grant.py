"""Grant worker read access to approved scope snapshot targets.

Revision ID: 0004_worker_snapshot_target_read
Revises: 0003_worker_manifests
Create Date: 2026-12-11
"""
from alembic import op

revision = "0004_worker_snapshot_target_read"
down_revision = "0003_worker_manifests"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # ScopeSnapshot.targets uses select-in loading. The worker must be able to
    # read the immutable child rows in order to verify the complete snapshot.
    if op.get_bind().dialect.name == "postgresql":
        op.execute("GRANT SELECT ON TABLE scope_snapshot_targets TO cf_worker")


def downgrade() -> None:
    if op.get_bind().dialect.name == "postgresql":
        op.execute("REVOKE SELECT ON TABLE scope_snapshot_targets FROM cf_worker")
