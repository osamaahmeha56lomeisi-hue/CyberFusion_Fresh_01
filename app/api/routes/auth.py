from urllib.parse import urlsplit

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import Principal, get_principal, require_csrf
from app.core.config import Settings
from app.db.session import get_db
from app.models import User
from app.schemas.auth import CurrentUserResponse, LoginRequest, LoginResponse, MessageResponse, UserPublic
from app.services.audit import record_audit_event
from app.services.auth import (
    authenticate_and_create_session,
    login_retry_after_seconds,
    record_failed_login,
    reset_pair_login_bucket,
    revoke_session,
)

router = APIRouter(prefix="/api/v1/auth", tags=["authentication"])


def _is_same_origin_login(request: Request) -> bool:
    """Reject browser login posts carrying a foreign Origin or cross-site fetch marker.

    Non-browser clients may omit Origin; browser requests that include it must match
    the request Host. Scheme is not compared because TLS may terminate at a trusted proxy.
    """
    fetch_site = request.headers.get("sec-fetch-site", "").lower()
    if fetch_site == "cross-site":
        return False

    origin = request.headers.get("origin")
    if origin is None:
        return True

    try:
        parsed = urlsplit(origin)
        host = request.headers.get("host", "").lower()
        return (
            parsed.scheme in {"http", "https"}
            and bool(parsed.netloc)
            and parsed.netloc.lower() == host
            and parsed.path == ""
            and parsed.query == ""
            and parsed.fragment == ""
            and parsed.username is None
            and parsed.password is None
        )
    except ValueError:
        return False


def _public_user(user: User) -> UserPublic:
    return UserPublic(
        id=user.id,
        username=user.username,
        email=user.email,
        role=user.role.name,
    )


@router.post("/login", response_model=LoginResponse)
def login(payload: LoginRequest, request: Request, response: Response, db: Session = Depends(get_db)):
    settings: Settings = request.app.state.settings
    client_ip = request.client.host if request.client else "unknown"
    if not _is_same_origin_login(request):
        record_audit_event(
            db,
            action="AUTH_LOGIN_ORIGIN_DENIED",
            result="DENIED",
            actor_type="ANONYMOUS",
            ip_address=client_ip,
            request_id=getattr(request.state, "request_id", None),
        )
        db.commit()
        raise HTTPException(status_code=403, detail="Cross-origin login request rejected")
    normalized_username = payload.username.strip().lower()
    retry_after = login_retry_after_seconds(db, client_ip=client_ip, username=normalized_username)
    if retry_after is not None:
        record_audit_event(
            db,
            action="AUTH_LOGIN_THROTTLED",
            result="DENIED",
            actor_type="ANONYMOUS",
            ip_address=client_ip,
            request_id=getattr(request.state, "request_id", None),
            metadata={"retry_after_seconds": retry_after},
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many login attempts. Try again later.",
            headers={"Retry-After": str(retry_after)},
        )

    result = authenticate_and_create_session(
        db,
        username=payload.username,
        password=payload.password,
        settings=settings,
        user_agent=request.headers.get("user-agent"),
    )
    if result is None:
        record_failed_login(db, client_ip=client_ip, username=normalized_username)
        record_audit_event(
            db,
            action="AUTH_LOGIN_FAILED",
            result="DENIED",
            actor_type="ANONYMOUS",
            ip_address=client_ip,
            request_id=getattr(request.state, "request_id", None),
            metadata={"username": payload.username.strip().lower()},
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password",
        )

    reset_pair_login_bucket(db, client_ip=client_ip, username=normalized_username)
    record_audit_event(
        db,
        action="AUTH_LOGIN_SUCCEEDED",
        result="SUCCESS",
        actor_type="USER",
        actor_user_id=result.user.id,
        ip_address=client_ip,
        resource_type="USER_SESSION",
        resource_id=result.session.id,
        request_id=getattr(request.state, "request_id", None),
    )
    db.commit()
    response.set_cookie(
        key=settings.session_cookie_name,
        value=result.raw_session_token,
        max_age=settings.session_ttl_minutes * 60,
        httponly=True,
        secure=settings.session_cookie_secure,
        samesite=settings.session_cookie_samesite,
        path="/",
    )
    return LoginResponse(
        user=_public_user(result.user),
        csrf_token=result.raw_csrf_token,
        expires_in=settings.session_ttl_minutes * 60,
    )


@router.get("/me", response_model=CurrentUserResponse)
def me(principal: Principal = Depends(get_principal)) -> CurrentUserResponse:
    return CurrentUserResponse(user=_public_user(principal.user))


@router.post("/logout", response_model=MessageResponse)
def logout(
    request: Request,
    response: Response,
    principal: Principal = Depends(require_csrf),
    db: Session = Depends(get_db),
) -> MessageResponse:
    revoke_session(db, principal.session)
    record_audit_event(
        db,
        action="AUTH_LOGOUT",
        result="SUCCESS",
        actor_type="USER",
        actor_user_id=principal.user.id,
        ip_address=request.client.host if request.client else None,
        resource_type="USER_SESSION",
        resource_id=principal.session.id,
        request_id=getattr(request.state, "request_id", None),
    )
    db.commit()
    response.delete_cookie(
        key=request.app.state.settings.session_cookie_name,
        path="/",
        secure=request.app.state.settings.session_cookie_secure,
        httponly=True,
        samesite=request.app.state.settings.session_cookie_samesite,
    )
    return MessageResponse(message="Logged out")
