from datetime import datetime
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, model_validator

TargetType = Literal["IP", "CIDR", "HOSTNAME", "DOMAIN", "URL"]


class ScopeTargetCreate(BaseModel):
    target: str = Field(min_length=1, max_length=2048)
    target_type: TargetType
    constraints: dict[str, Any] = Field(default_factory=dict)


class ScopeCreate(BaseModel):
    name: str = Field(min_length=2, max_length=150)
    description: str | None = Field(default=None, max_length=4000)
    valid_from: datetime | None = None
    valid_until: datetime | None = None
    targets: list[ScopeTargetCreate] = Field(min_length=1, max_length=100)

    @model_validator(mode="after")
    def validate_window(self) -> "ScopeCreate":
        if self.valid_from and self.valid_until and self.valid_from >= self.valid_until:
            raise ValueError("valid_from must be earlier than valid_until")
        return self


class ScopeTargetRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    target: str
    canonical_target: str
    target_type: str
    constraints_json: dict[str, Any]


class ScopeRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    owner_id: UUID
    name: str
    description: str | None
    status: str
    version: int
    valid_from: datetime | None
    valid_until: datetime | None
    created_at: datetime
    updated_at: datetime
    targets: list[ScopeTargetRead]


class ScopeValidationResponse(BaseModel):
    scope_id: UUID
    valid: bool
    errors: list[dict[str, str]]
    dns_resolution_performed: bool = False
    network_egress_enforced: bool = False


class ScopeActivationResponse(BaseModel):
    scope_id: UUID
    status: str
    snapshot_id: UUID
    snapshot_hash: str
    policy_version: str


class ScopeMembershipRequest(BaseModel):
    target: str = Field(min_length=1, max_length=2048)


class ScopeMembershipResponse(BaseModel):
    scope_id: UUID
    requested_target: str
    allowed_by_logical_scope: bool
    reasons: list[str]
    execution_authorized: bool = False
    warning: str = (
        "Logical membership is not execution authorization. DNS pinning, policy approval, "
        "worker verification, and network egress enforcement are not enabled in Gate 5.1."
    )
