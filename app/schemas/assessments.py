from datetime import datetime
from typing import Any
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, model_validator


class AssessmentCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    scope_id: UUID
    objective: str = Field(min_length=10, max_length=2000)


class AssessmentRead(BaseModel):
    id: UUID
    scope_id: UUID
    scope_snapshot_id: UUID | None
    created_by: UUID
    objective: str
    status: str
    version: int
    created_at: datetime
    approved_at: datetime | None
    approved_by: UUID | None
    started_at: datetime | None
    finished_at: datetime | None

    model_config = ConfigDict(from_attributes=True)


class AssessmentValidationResponse(BaseModel):
    assessment_id: UUID
    valid: bool
    status: str
    errors: list[dict[str, str]]
    snapshot_verified: bool


class AssessmentApprovalResponse(BaseModel):
    assessment_id: UUID
    status: str
    approved_by: UUID
    approved_at: datetime
    scope_snapshot_id: UUID


class JobEnqueueRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    idempotency_key: str = Field(min_length=12, max_length=200, pattern=r"^[A-Za-z0-9._:-]+$")


class JobRead(BaseModel):
    id: UUID
    assessment_id: UUID | None
    job_type: str
    status: str
    priority: int
    idempotency_key: str
    attempt: int
    max_attempts: int
    available_at: datetime
    started_at: datetime | None
    completed_at: datetime | None
    last_error_code: str | None
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class AssessmentEnqueueResponse(BaseModel):
    assessment_id: UUID
    assessment_status: str
    job: JobRead
    idempotent_replay: bool = False


class ExecutionManifestRead(BaseModel):
    id: UUID
    job_id: UUID
    attempt: int
    worker_id: str
    lease_generation: int
    manifest_version: str
    job_type: str
    handler_name: str
    scope_snapshot_id: UUID
    scope_snapshot_hash: str
    manifest_hash: str
    manifest_hash_valid: bool
    tool_execution_enabled: bool
    external_network_access: bool
    created_at: datetime
