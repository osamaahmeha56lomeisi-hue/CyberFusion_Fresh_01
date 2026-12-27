"""Add immutable policy decision records for Gate 5.2.1.

Revision ID: 0002_policy_decisions
Revises: 0001_gate5_foundation
Create Date: 2026-12-04
"""
import sqlalchemy as sa

from alembic import op

revision = "0002_policy_decisions"
down_revision = "0001_gate5_foundation"
branch_labels = None
depends_on = None


_REASON_CODES = (
    "'POLICY_SATISFIED','AUTHENTICATION_REQUIRED','PRINCIPAL_DISABLED',"
    "'PERMISSION_MISSING','RESOURCE_ACCESS_DENIED','ASSESSMENT_NOT_ACTIVE',"
    "'ASSESSMENT_STATE_TRANSITION_INVALID','SCOPE_SNAPSHOT_MISSING',"
    "'SCOPE_SNAPSHOT_MISMATCH','TARGET_OUT_OF_SCOPE','JOB_LEASE_NOT_OWNED',"
    "'WORKER_NOT_AUTHORIZED','UNSUPPORTED_ACTION','POLICY_CONFIGURATION_ERROR',"
    "'REQUIRED_FACT_MISSING','SEPARATION_OF_DUTIES_VIOLATION','SCOPE_STATE_INVALID'"
)


def upgrade() -> None:
    op.create_table(
        "policy_decisions",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("effect", sa.String(length=10), nullable=False),
        sa.Column("action", sa.String(length=100), nullable=False),
        sa.Column("policy_version", sa.String(length=100), nullable=False),
        sa.Column("policy_hash", sa.String(length=64), nullable=False),
        sa.Column("principal_type", sa.String(length=30), nullable=False),
        sa.Column("principal_id", sa.String(length=150), nullable=True),
        sa.Column("actor_user_id", sa.Uuid(), nullable=True),
        sa.Column("resource_type", sa.String(length=100), nullable=True),
        sa.Column("resource_id", sa.String(length=150), nullable=True),
        sa.Column("assessment_id", sa.String(length=150), nullable=True),
        sa.Column("scope_snapshot_id", sa.String(length=150), nullable=True),
        sa.Column("job_id", sa.String(length=150), nullable=True),
        sa.Column("reason_code", sa.String(length=100), nullable=False),
        sa.Column("request_id", sa.String(length=100), nullable=True),
        sa.Column("correlation_id", sa.String(length=100), nullable=True),
        sa.Column("metadata", sa.JSON(), nullable=False),
        sa.Column("evaluated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "effect IN ('ALLOW','DENY')",
            name=op.f("ck_policy_decisions_policy_decision_effect"),
        ),
        sa.CheckConstraint(
            "principal_type IN ('USER','SERVICE','SYSTEM','ANONYMOUS')",
            name=op.f("ck_policy_decisions_policy_principal_type"),
        ),
        sa.CheckConstraint(
            f"reason_code IN ({_REASON_CODES})",
            name=op.f("ck_policy_decisions_policy_decision_reason_code"),
        ),
        sa.ForeignKeyConstraint(
            ["actor_user_id"], ["users.id"], name=op.f("fk_policy_decisions_actor_user_id_users")
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_policy_decisions")),
    )
    op.create_index(
        "ix_policy_decisions_principal_time",
        "policy_decisions",
        ["principal_type", "principal_id", "evaluated_at"],
    )
    op.create_index(
        "ix_policy_decisions_resource_time",
        "policy_decisions",
        ["resource_type", "resource_id", "evaluated_at"],
    )
    op.create_index(
        "ix_policy_decisions_assessment_time",
        "policy_decisions",
        ["assessment_id", "evaluated_at"],
    )
    op.create_index(
        "ix_policy_decisions_job_time",
        "policy_decisions",
        ["job_id", "evaluated_at"],
    )
    op.create_index("ix_policy_decisions_evaluated_at", "policy_decisions", ["evaluated_at"])

    if op.get_bind().dialect.name == "postgresql":
        # The existing Gate 5.1 append-only trigger function is reused.
        op.execute(
            "CREATE TRIGGER protect_policy_decisions_mutation "
            "BEFORE UPDATE OR DELETE ON policy_decisions "
            "FOR EACH ROW EXECUTE FUNCTION cyberfusion_reject_immutable_mutation()"
        )
        op.execute("REVOKE UPDATE, DELETE ON TABLE policy_decisions FROM cf_app")


def downgrade() -> None:
    if op.get_bind().dialect.name == "postgresql":
        op.execute("DROP TRIGGER IF EXISTS protect_policy_decisions_mutation ON policy_decisions")
    op.drop_index("ix_policy_decisions_evaluated_at", table_name="policy_decisions")
    op.drop_index("ix_policy_decisions_job_time", table_name="policy_decisions")
    op.drop_index("ix_policy_decisions_assessment_time", table_name="policy_decisions")
    op.drop_index("ix_policy_decisions_resource_time", table_name="policy_decisions")
    op.drop_index("ix_policy_decisions_principal_time", table_name="policy_decisions")
    op.drop_table("policy_decisions")
