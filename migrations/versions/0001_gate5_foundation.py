"""Gate 5.1 foundation: identity, RBAC, sessions, scopes, assessments, audit, and jobs.

Revision ID: 0001_gate5_foundation
Revises:
Create Date: 2026-11-05
"""
import sqlalchemy as sa

from alembic import op

revision = "0001_gate5_foundation"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    # Alembic-generated operations from Gate 5.1 metadata.
    op.create_table('auth_login_attempts',
    sa.Column('id', sa.Uuid(), nullable=False),
    sa.Column('key_hash', sa.String(length=64), nullable=False),
    sa.Column('bucket_type', sa.String(length=20), nullable=False),
    sa.Column('failed_attempts', sa.Integer(), nullable=False),
    sa.Column('window_started_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('blocked_until', sa.DateTime(timezone=True), nullable=True),
    sa.Column('last_attempt_at', sa.DateTime(timezone=True), nullable=False),
    sa.CheckConstraint("bucket_type IN ('PAIR','IP')",
        name=op.f('ck_auth_login_attempts_login_bucket_type')),
    sa.CheckConstraint('failed_attempts >= 0',
        name=op.f('ck_auth_login_attempts_login_failed_attempts_nonnegative')),
    sa.PrimaryKeyConstraint('id', name=op.f('pk_auth_login_attempts')),
    sa.UniqueConstraint('key_hash', name=op.f('uq_auth_login_attempts_key_hash'))
    )
    op.create_table('outbox_events',
    sa.Column('id', sa.Uuid(), nullable=False),
    sa.Column('event_type', sa.String(length=150), nullable=False),
    sa.Column('aggregate_type', sa.String(length=100), nullable=False),
    sa.Column('aggregate_id', sa.Uuid(), nullable=False),
    sa.Column('payload', sa.JSON(), nullable=False),
    sa.Column('status', sa.String(length=30), nullable=False),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('published_at', sa.DateTime(timezone=True), nullable=True),
    sa.PrimaryKeyConstraint('id', name=op.f('pk_outbox_events'))
    )
    op.create_table('permissions',
    sa.Column('id', sa.Uuid(), nullable=False),
    sa.Column('key', sa.String(length=100), nullable=False),
    sa.Column('description', sa.Text(), nullable=True),
    sa.PrimaryKeyConstraint('id', name=op.f('pk_permissions')),
    sa.UniqueConstraint('key', name=op.f('uq_permissions_key'))
    )
    op.create_table('roles',
    sa.Column('id', sa.Uuid(), nullable=False),
    sa.Column('name', sa.String(length=50), nullable=False),
    sa.Column('description', sa.Text(), nullable=True),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.PrimaryKeyConstraint('id', name=op.f('pk_roles')),
    sa.UniqueConstraint('name', name=op.f('uq_roles_name'))
    )
    op.create_table('role_permissions',
    sa.Column('role_id', sa.Uuid(), nullable=False),
    sa.Column('permission_id', sa.Uuid(), nullable=False),
    sa.ForeignKeyConstraint(['permission_id'], ['permissions.id'],
        name=op.f('fk_role_permissions_permission_id_permissions'), ondelete='CASCADE'),
    sa.ForeignKeyConstraint(['role_id'], ['roles.id'],
        name=op.f('fk_role_permissions_role_id_roles'), ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('role_id', 'permission_id', name=op.f('pk_role_permissions'))
    )
    op.create_table('users',
    sa.Column('id', sa.Uuid(), nullable=False),
    sa.Column('username', sa.String(length=100), nullable=False),
    sa.Column('email', sa.String(length=255), nullable=True),
    sa.Column('password_hash', sa.Text(), nullable=False),
    sa.Column('role_id', sa.Uuid(), nullable=False),
    sa.Column('status', sa.String(length=30), nullable=False),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('last_login_at', sa.DateTime(timezone=True), nullable=True),
    sa.CheckConstraint("status IN ('ACTIVE','DISABLED','LOCKED','PENDING')",
        name=op.f('ck_users_user_status')),
    sa.ForeignKeyConstraint(['role_id'], ['roles.id'], name=op.f('fk_users_role_id_roles')),
    sa.PrimaryKeyConstraint('id', name=op.f('pk_users')),
    sa.UniqueConstraint('email', name=op.f('uq_users_email'))
    )
    op.create_index(op.f('ix_users_username'), 'users', ['username'], unique=True)
    op.create_table('audit_events',
    sa.Column('id', sa.Uuid(), nullable=False),
    sa.Column('actor_type', sa.String(length=30), nullable=False),
    sa.Column('actor_user_id', sa.Uuid(), nullable=True),
    sa.Column('action', sa.String(length=100), nullable=False),
    sa.Column('resource_type', sa.String(length=100), nullable=True),
    sa.Column('resource_id', sa.Uuid(), nullable=True),
    sa.Column('result', sa.String(length=30), nullable=False),
    sa.Column('ip_address', sa.String(length=64), nullable=True),
    sa.Column('request_id', sa.String(length=100), nullable=True),
    sa.Column('correlation_id', sa.String(length=100), nullable=True),
    sa.Column('metadata', sa.JSON(), nullable=False),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.CheckConstraint("actor_type IN ('USER','SERVICE','SYSTEM','ANONYMOUS')",
        name=op.f('ck_audit_events_audit_actor_type')),
    sa.CheckConstraint("result IN ('SUCCESS','DENIED','FAILED','PARTIAL')",
        name=op.f('ck_audit_events_audit_result')),
    sa.ForeignKeyConstraint(['actor_user_id'], ['users.id'],
        name=op.f('fk_audit_events_actor_user_id_users')),
    sa.PrimaryKeyConstraint('id', name=op.f('pk_audit_events'))
    )
    op.create_index(op.f('ix_audit_events_created_at'), 'audit_events', ['created_at'],
        unique=False)
    op.create_index('ix_audit_resource', 'audit_events', ['resource_type', 'resource_id'],
        unique=False)
    op.create_table('scopes',
    sa.Column('id', sa.Uuid(), nullable=False),
    sa.Column('owner_id', sa.Uuid(), nullable=False),
    sa.Column('name', sa.String(length=150), nullable=False),
    sa.Column('description', sa.Text(), nullable=True),
    sa.Column('status', sa.String(length=30), nullable=False),
    sa.Column('version', sa.Integer(), nullable=False),
    sa.Column('valid_from', sa.DateTime(timezone=True), nullable=True),
    sa.Column('valid_until', sa.DateTime(timezone=True), nullable=True),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
    sa.CheckConstraint("status IN ('DRAFT','ACTIVE','REVOKED','EXPIRED')",
        name=op.f('ck_scopes_scope_status')),
    sa.CheckConstraint('version >= 1', name=op.f('ck_scopes_scope_version_positive')),
    sa.ForeignKeyConstraint(['owner_id'], ['users.id'], name=op.f('fk_scopes_owner_id_users')),
    sa.PrimaryKeyConstraint('id', name=op.f('pk_scopes'))
    )
    op.create_table('user_sessions',
    sa.Column('id', sa.Uuid(), nullable=False),
    sa.Column('user_id', sa.Uuid(), nullable=False),
    sa.Column('token_hash', sa.String(length=64), nullable=False),
    sa.Column('csrf_token_hash', sa.String(length=64), nullable=False),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('expires_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('last_seen_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('revoked_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('user_agent', sa.String(length=512), nullable=True),
    sa.ForeignKeyConstraint(['user_id'], ['users.id'],
        name=op.f('fk_user_sessions_user_id_users'), ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id', name=op.f('pk_user_sessions')),
    sa.UniqueConstraint('token_hash', name=op.f('uq_user_sessions_token_hash'))
    )
    op.create_index('ix_user_sessions_user_expiry', 'user_sessions', ['user_id', 'expires_at'],
        unique=False)
    op.create_table('scope_snapshots',
    sa.Column('id', sa.Uuid(), nullable=False),
    sa.Column('scope_id', sa.Uuid(), nullable=False),
    sa.Column('scope_version', sa.Integer(), nullable=False),
    sa.Column('policy_version', sa.String(length=50), nullable=False),
    sa.Column('snapshot_hash', sa.String(length=64), nullable=False),
    sa.Column('snapshot_json', sa.JSON(), nullable=False),
    sa.Column('approved_by', sa.Uuid(), nullable=False),
    sa.Column('approved_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.CheckConstraint('scope_version >= 1',
        name=op.f('ck_scope_snapshots_snapshot_scope_version_positive')),
    sa.ForeignKeyConstraint(['approved_by'], ['users.id'],
        name=op.f('fk_scope_snapshots_approved_by_users')),
    sa.ForeignKeyConstraint(['scope_id'], ['scopes.id'],
        name=op.f('fk_scope_snapshots_scope_id_scopes')),
    sa.PrimaryKeyConstraint('id', name=op.f('pk_scope_snapshots')),
    sa.UniqueConstraint('scope_id', 'scope_version', name='uq_scope_snapshot_version'),
    sa.UniqueConstraint('snapshot_hash', name=op.f('uq_scope_snapshots_snapshot_hash'))
    )
    op.create_table('scope_targets',
    sa.Column('id', sa.Uuid(), nullable=False),
    sa.Column('scope_id', sa.Uuid(), nullable=False),
    sa.Column('target', sa.Text(), nullable=False),
    sa.Column('canonical_target', sa.Text(), nullable=False),
    sa.Column('target_type', sa.String(length=30), nullable=False),
    sa.Column('constraints_json', sa.JSON(), nullable=False),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.CheckConstraint("target_type IN ('IP','CIDR','HOSTNAME','DOMAIN','URL')",
        name=op.f('ck_scope_targets_scope_target_type')),
    sa.ForeignKeyConstraint(['scope_id'], ['scopes.id'],
        name=op.f('fk_scope_targets_scope_id_scopes'), ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id', name=op.f('pk_scope_targets')),
    sa.UniqueConstraint('scope_id', 'canonical_target', name='uq_scope_target_canonical')
    )
    op.create_table('assessments',
    sa.Column('id', sa.Uuid(), nullable=False),
    sa.Column('scope_id', sa.Uuid(), nullable=False),
    sa.Column('scope_snapshot_id', sa.Uuid(), nullable=True),
    sa.Column('created_by', sa.Uuid(), nullable=False),
    sa.Column('objective', sa.Text(), nullable=False),
    sa.Column('status', sa.String(length=30), nullable=False),
    sa.Column('version', sa.Integer(), nullable=False),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('approved_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('approved_by', sa.Uuid(), nullable=True),
    sa.Column('started_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('finished_at', sa.DateTime(timezone=True), nullable=True),
    sa.CheckConstraint(
        "status IN ('DRAFT','VALIDATED','APPROVED','QUEUED','RUNNING',"
        "'ANALYZING','REVIEW','COMPLETED','PARTIAL','FAILED','CANCELLED')",
        name=op.f('ck_assessments_assessment_status'),
    ),
    sa.CheckConstraint('version >= 1', name=op.f('ck_assessments_assessment_version_positive')),
    sa.ForeignKeyConstraint(['approved_by'], ['users.id'],
        name=op.f('fk_assessments_approved_by_users')),
    sa.ForeignKeyConstraint(['created_by'], ['users.id'],
        name=op.f('fk_assessments_created_by_users')),
    sa.ForeignKeyConstraint(['scope_id'], ['scopes.id'],
        name=op.f('fk_assessments_scope_id_scopes')),
    sa.ForeignKeyConstraint(['scope_snapshot_id'], ['scope_snapshots.id'],
        name=op.f('fk_assessments_scope_snapshot_id_scope_snapshots')),
    sa.PrimaryKeyConstraint('id', name=op.f('pk_assessments'))
    )
    op.create_table('scope_snapshot_targets',
    sa.Column('id', sa.Uuid(), nullable=False),
    sa.Column('snapshot_id', sa.Uuid(), nullable=False),
    sa.Column('target', sa.Text(), nullable=False),
    sa.Column('canonical_target', sa.Text(), nullable=False),
    sa.Column('target_type', sa.String(length=30), nullable=False),
    sa.Column('constraints_json', sa.JSON(), nullable=False),
    sa.CheckConstraint("target_type IN ('IP','CIDR','HOSTNAME','DOMAIN','URL')",
        name=op.f('ck_scope_snapshot_targets_snapshot_target_type')),
    sa.ForeignKeyConstraint(['snapshot_id'], ['scope_snapshots.id'],
        name=op.f('fk_scope_snapshot_targets_snapshot_id_scope_snapshots'), ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id', name=op.f('pk_scope_snapshot_targets'))
    )
    op.create_table('assessment_configs',
    sa.Column('id', sa.Uuid(), nullable=False),
    sa.Column('assessment_id', sa.Uuid(), nullable=False),
    sa.Column('planner_version', sa.String(length=50), nullable=True),
    sa.Column('policy_version', sa.String(length=50), nullable=True),
    sa.Column('configuration_json', sa.JSON(), nullable=False),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.ForeignKeyConstraint(['assessment_id'], ['assessments.id'],
        name=op.f('fk_assessment_configs_assessment_id_assessments'), ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id', name=op.f('pk_assessment_configs')),
    sa.UniqueConstraint('assessment_id', name=op.f('uq_assessment_configs_assessment_id'))
    )
    op.create_table('jobs',
    sa.Column('id', sa.Uuid(), nullable=False),
    sa.Column('assessment_id', sa.Uuid(), nullable=True),
    sa.Column('job_type', sa.String(length=50), nullable=False),
    sa.Column('status', sa.String(length=30), nullable=False),
    sa.Column('priority', sa.Integer(), nullable=False),
    sa.Column('idempotency_key', sa.String(length=200), nullable=False),
    sa.Column('payload', sa.JSON(), nullable=False),
    sa.Column('attempt', sa.Integer(), nullable=False),
    sa.Column('max_attempts', sa.Integer(), nullable=False),
    sa.Column('available_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('started_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('completed_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('locked_by', sa.String(length=150), nullable=True),
    sa.Column('locked_until', sa.DateTime(timezone=True), nullable=True),
    sa.Column('heartbeat_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('last_error_code', sa.String(length=100), nullable=True),
    sa.Column('last_error_message', sa.Text(), nullable=True),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
    sa.CheckConstraint(
        "status IN ('PENDING','QUEUED','RUNNING','RETRY_WAIT','SUCCEEDED',"
        "'FAILED','CANCEL_REQUESTED','CANCELLED','EXPIRED','NEEDS_REVIEW')",
        name=op.f('ck_jobs_job_status'),
    ),
    sa.CheckConstraint('attempt >= 0 AND max_attempts >= 1',
        name=op.f('ck_jobs_job_attempt_bounds')),
    sa.ForeignKeyConstraint(['assessment_id'], ['assessments.id'],
        name=op.f('fk_jobs_assessment_id_assessments'), ondelete='RESTRICT'),
    sa.PrimaryKeyConstraint('id', name=op.f('pk_jobs')),
    sa.UniqueConstraint('idempotency_key', name=op.f('uq_jobs_idempotency_key'))
    )
    op.create_index('ix_jobs_status_available', 'jobs', ['status', 'available_at'], unique=False)
    op.create_table('job_events',
    sa.Column('id', sa.Uuid(), nullable=False),
    sa.Column('job_id', sa.Uuid(), nullable=False),
    sa.Column('previous_status', sa.String(length=30), nullable=True),
    sa.Column('new_status', sa.String(length=30), nullable=False),
    sa.Column('actor_type', sa.String(length=30), nullable=False),
    sa.Column('actor_id', sa.String(length=150), nullable=True),
    sa.Column('message', sa.Text(), nullable=True),
    sa.Column('metadata', sa.JSON(), nullable=False),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.ForeignKeyConstraint(['job_id'], ['jobs.id'], name=op.f('fk_job_events_job_id_jobs')),
    sa.PrimaryKeyConstraint('id', name=op.f('pk_job_events'))
    )
    op.create_index(op.f('ix_job_events_created_at'), 'job_events', ['created_at'], unique=False)
    

    # PostgreSQL protections for append-only and approved immutable records.
    if op.get_bind().dialect.name == "postgresql":
        op.execute("""
        CREATE OR REPLACE FUNCTION cyberfusion_reject_immutable_mutation()
        RETURNS trigger AS $$
        BEGIN
            RAISE EXCEPTION 'Table % is immutable/append-only', TG_TABLE_NAME
                USING ERRCODE = '55000';
        END;
        $$ LANGUAGE plpgsql;
        """)
        for table_name in ("audit_events", "job_events", "scope_snapshots",
            "scope_snapshot_targets"):
            op.execute(
                f"CREATE TRIGGER protect_{table_name}_mutation "
                f"BEFORE UPDATE OR DELETE ON {table_name} "
                "FOR EACH ROW EXECUTE FUNCTION cyberfusion_reject_immutable_mutation()"
            )


def downgrade() -> None:
    if op.get_bind().dialect.name == "postgresql":
        for table_name in ("audit_events", "job_events", "scope_snapshots",
            "scope_snapshot_targets"):
            op.execute(f"DROP TRIGGER IF EXISTS protect_{table_name}_mutation ON {table_name}")
        op.execute("DROP FUNCTION IF EXISTS cyberfusion_reject_immutable_mutation()")

    op.drop_table('job_events')
    op.drop_table('jobs')
    op.drop_table('assessment_configs')
    op.drop_table('scope_snapshot_targets')
    op.drop_table('assessments')
    op.drop_table('scope_targets')
    op.drop_table('scope_snapshots')
    op.drop_table('user_sessions')
    op.drop_table('scopes')
    op.drop_table('audit_events')
    op.drop_table('users')
    op.drop_table('role_permissions')
    op.drop_table('roles')
    op.drop_table('permissions')
    op.drop_table('outbox_events')
    op.drop_table('auth_login_attempts')
