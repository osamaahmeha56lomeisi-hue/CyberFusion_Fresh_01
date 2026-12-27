from __future__ import annotations

from collections.abc import Generator
from uuid import UUID, uuid4

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from sqlalchemy.orm import Session, sessionmaker
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.api.routes import assessments, audit, auth, health, scopes
from app.core.config import Settings, get_settings
from app.db.session import get_db
from app.services.scopes import ScopeBusinessError


def create_app(
    settings: Settings | None = None,
    session_factory: sessionmaker[Session] | None = None,
) -> FastAPI:
    active_settings = settings or get_settings()
    application = FastAPI(
        title=active_settings.app_name,
        version="0.1.0",
        description=(
            "CyberFusion Gate 5.1 foundation with Gate 5.2.1 policy enforcement and "
            "Gate 5.2.2 assessment lifecycle and PostgreSQL-backed job persistence. "
            "No worker execution, security tool execution, or external scanning "
            "is enabled in this release."
        ),
        docs_url="/docs" if active_settings.app_env != "production" else None,
        redoc_url="/redoc" if active_settings.app_env != "production" else None,
    )
    application.state.settings = active_settings

    if session_factory is not None:
        def override_get_db() -> Generator[Session]:
            with session_factory() as db:
                yield db

        application.dependency_overrides[get_db] = override_get_db

    @application.middleware("http")
    async def request_context(request: Request, call_next):
        supplied_request_id = request.headers.get("X-Request-ID")
        try:
            request_id = str(UUID(supplied_request_id)) if supplied_request_id else str(uuid4())
        except ValueError:
            request_id = str(uuid4())
        request.state.request_id = request_id
        response = await call_next(request)
        response.headers["X-Request-ID"] = request_id
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Cache-Control"] = "no-store"
        if active_settings.app_env == "production":
            response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
            response.headers["Content-Security-Policy"] = (
                "default-src 'none'; frame-ancestors 'none'"
            )
        return response

    @application.exception_handler(ScopeBusinessError)
    async def scope_business_error_handler(request: Request, exc: ScopeBusinessError):
        return JSONResponse(
            status_code=exc.status_code,
            content={
                "error": {
                    "code": exc.code,
                    "message": exc.message,
                    "request_id": getattr(request.state, "request_id", None),
                    "details": {},
                }
            },
        )

    @application.exception_handler(StarletteHTTPException)
    async def http_error_handler(request: Request, exc: StarletteHTTPException):
        code_by_status = {
            401: "AUTH_INVALID",
            403: "AUTH_FORBIDDEN",
            404: "RESOURCE_NOT_FOUND",
            409: "RESOURCE_CONFLICT",
            429: "RATE_LIMITED",
        }
        message = exc.detail if isinstance(exc.detail, str) else "Request could not be completed"
        return JSONResponse(
            status_code=exc.status_code,
            headers=exc.headers,
            content={
                "error": {
                    "code": code_by_status.get(exc.status_code, "REQUEST_REJECTED"),
                    "message": message,
                    "request_id": getattr(request.state, "request_id", None),
                    "details": {},
                }
            },
        )

    @application.exception_handler(RequestValidationError)
    async def validation_error_handler(request: Request, exc: RequestValidationError):
        safe_errors = [
            {"location": list(item.get("loc", ())), "type": item.get("type"),
                "message": item.get("msg")}
            for item in exc.errors()
        ]
        return JSONResponse(
            status_code=422,
            content={
                "error": {
                    "code": "VALIDATION_ERROR",
                    "message": "Request validation failed",
                    "request_id": getattr(request.state, "request_id", None),
                    "details": {"errors": safe_errors},
                }
            },
        )

    application.include_router(health.router)
    application.include_router(auth.router)
    application.include_router(scopes.router)
    application.include_router(assessments.router)
    application.include_router(audit.router)
    return application


app = create_app()
