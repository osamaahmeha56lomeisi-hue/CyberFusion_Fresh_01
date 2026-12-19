from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field


class LoginRequest(BaseModel):
    username: str = Field(min_length=3, max_length=100)
    password: str = Field(min_length=1, max_length=128)


class UserPublic(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    username: str
    email: str | None
    role: str


class LoginResponse(BaseModel):
    user: UserPublic
    csrf_token: str
    expires_in: int


class MessageResponse(BaseModel):
    message: str


class CurrentUserResponse(BaseModel):
    user: UserPublic
