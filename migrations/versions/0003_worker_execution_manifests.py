"""Gate 5.3 worker registration, fenced leases, and immutable execution manifests.

Revision ID: 0003_worker_manifests
Revises: 0002_policy_decisions
Create Date: 2026-12-11
"""
import sqlalchemy as sa

from alembic import op

revision = "0003_worker_manifests"
down_revision = "0002_policy_decisions"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("jobs", sa.Column("lease_generation", sa.Integer(), nullable=False,
        server_default="0"))
    op.add_column("jobs", sa.Column("lease_token", sa.Uuid(), nullable=True))
    with op.batch_alter_table("jobs") as batch_op:
        batch_op.create_check_constraint(
            "ck_jobs_lease_generation_nonnegative", "lease_generation >= 0"
        )

    op.create_table(
        "worker_registrations",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("worker_id", sa.String(length=150), nullable=False),
        sa.Column("token_hash", sa.String(length=64), nullable=False),
        sa.Column("allowed_job_types", sa.JSON(), nullable=False),
        sa.Column("status", sa.String(length=20), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint("status IN ('ACTIVE','REVOKED')",
            name="ck_worker_registrations_worker_registration_status"),
        sa.CheckConstraint("length(token_hash) = 64",
            name="ck_worker_registrations_worker_token_hash_length"),
        sa.PrimaryKeyConstraint("id", name="pk_worker_registrations"),
        sa.UniqueConstraint("worker_id", name="uq_worker_registrations_worker_id"),
        sa.UniqueConstraint("token_hash", name="uq_worker_registrations_token_hash"),
    )

    op.create_table(
        "execution_manifests",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("job_id", sa.Uuid(), nullable=False),
        sa.Column("attempt", sa.Integer(), nullable=False),
        sa.Column("assessment_id", sa.Uuid(), nullable=False),
        sa.Column("scope_snapshot_id", sa.Uuid(), nullable=False),
        sa.Column("worker_id", sa.String(length=150), nullable=False),
        sa.Column("lease_generation", sa.Integer(), nullable=False),
        sa.Column("manifest_version", sa.String(length=50), nullable=False),
        sa.Column("job_type", sa.String(length=50), nullable=False),
        sa.Column("handler_name", sa.String(length=100), nullable=False),
        sa.Column("policy_version", sa.String(length=100), nullable=False),
        sa.Column("scope_snapshot_hash", sa.String(length=64), nullable=False),
        sa.Column("manifest_json", sa.JSON(), nullable=False),
        sa.Column("manifest_hash", sa.String(length=64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("attempt >= 1",
            name="ck_execution_manifests_execution_manifest_attempt_positive"),
        sa.CheckConstraint("length(manifest_hash) = 64",
            name="ck_execution_manifests_execution_manifest_hash_length"),
        sa.CheckConstraint("lease_generation >= 1",
            name="ck_execution_manifests_execution_manifest_lease_generation_positive"),
        sa.ForeignKeyConstraint(["job_id"], ["jobs.id"], ondelete="RESTRICT",
            name="fk_execution_manifests_job_id_jobs"),
        sa.ForeignKeyConstraint(["assessment_id"], ["assessments.id"], ondelete="RESTRICT",
            name="fk_execution_manifests_assessment_id_assessments"),
        sa.ForeignKeyConstraint(["scope_snapshot_id"], ["scope_snapshots.id"],
            ondelete="RESTRICT", name="fk_execution_manifests_scope_snapshot_id_scope_snapshots"),
        sa.PrimaryKeyConstraint("id", name="pk_execution_manifests"),
        sa.UniqueConstraint("job_id", "attempt", name="uq_execution_manifest_job_attempt"),
        sa.UniqueConstraint("manifest_hash", name="uq_execution_manifests_manifest_hash"),
    )
    op.create_index("ix_execution_manifests_assessment_created", "execution_manifests",
        ["assessment_id", "created_at"])

    if op.get_bind().dialect.name == "postgresql":
        op.execute(
            "CREATE TRIGGER protect_execution_manifests_mutation "
            "BEFORE UPDATE OR DELETE ON execution_manifests "
            "FOR EACH ROW EXECUTE FUNCTION cyberfusion_reject_immutable_mutation()"
        )
        op.execute("REVOKE UPDATE, DELETE ON TABLE execution_manifests FROM cf_app")
        op.execute("REVOKE INSERT, UPDATE, DELETE ON TABLE worker_registrations FROM cf_app")
        op.execute("GRANT SELECT ON TABLE worker_registrations, execution_manifests TO cf_app")


def downgrade() -> None:
    if op.get_bind().dialect.name == "postgresql":
        op.execute(
            "DROP TRIGGER IF EXISTS protect_execution_manifests_mutation "
            "ON execution_manifests"
        )
    op.drop_index("ix_execution_manifests_assessment_created", table_name="execution_manifests")
    op.drop_table("execution_manifests")
    op.drop_table("worker_registrations")
    with op.batch_alter_table("jobs") as batch_op:
        batch_op.drop_constraint("ck_jobs_lease_generation_nonnegative", type_="check")
        batch_op.drop_column("lease_token")
        batch_op.drop_column("lease_generation")
