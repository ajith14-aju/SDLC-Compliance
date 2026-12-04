"""RFC 9457 / 7807 Problem Details errors for the v1 IDE API. @req REQ-014 @req REQ-022"""

from __future__ import annotations

from typing import Any

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field
from starlette.exceptions import HTTPException as StarletteHTTPException

PROBLEM_MEDIA_TYPE = "application/problem+json"


class ValidationIssue(BaseModel):
    """Single field or parameter validation issue."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    loc: tuple[str | int, ...]
    message: str
    type: str


class ProblemDetails(BaseModel):
    """RFC 9457 problem+json error response contract."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    type: str = Field(
        default="about:blank",
        description="URI reference identifying the problem type.",
    )
    title: str = Field(description="Short, human-readable summary of the problem type.")
    status: int = Field(ge=400, le=599, description="HTTP status code.")
    detail: str = Field(description="Human-readable explanation specific to this occurrence.")
    instance: str | None = Field(
        default=None,
        description="URI reference identifying the specific occurrence.",
    )
    code: str | None = Field(
        default=None,
        description="Machine-readable application error code.",
    )
    request_id: str | None = Field(
        default=None,
        description="Echoed Request-ID correlation header when supplied.",
    )
    errors: tuple[ValidationIssue, ...] = Field(
        default=(),
        description="Validation issues when status is 422.",
    )


class ProblemException(Exception):
    """Structured exception rendered as application/problem+json."""

    def __init__(
        self,
        *,
        status_code: int,
        title: str,
        detail: str,
        problem_type: str = "about:blank",
        code: str | None = None,
        headers: dict[str, str] | None = None,
        errors: tuple[ValidationIssue, ...] = (),
    ) -> None:
        self.status_code = status_code
        self.title = title
        self.detail = detail
        self.problem_type = problem_type
        self.code = code
        self.headers = headers or {}
        self.errors = errors
        super().__init__(detail)


def problem_response(
    *,
    request: Request,
    status_code: int,
    title: str,
    detail: str,
    problem_type: str = "about:blank",
    code: str | None = None,
    headers: dict[str, str] | None = None,
    errors: tuple[ValidationIssue, ...] = (),
) -> JSONResponse:
    """Build an RFC 9457 application/problem+json response."""
    request_id = request.headers.get("Request-ID") or request.headers.get("X-Request-ID")
    body = ProblemDetails(
        type=problem_type,
        title=title,
        status=status_code,
        detail=detail,
        instance=str(request.url.path),
        code=code,
        request_id=request_id,
        errors=errors,
    )
    return JSONResponse(
        status_code=status_code,
        content=body.model_dump(mode="json", exclude_none=True),
        media_type=PROBLEM_MEDIA_TYPE,
        headers=headers,
    )


_STATUS_TITLES: dict[int, str] = {
    400: "Bad Request",
    401: "Unauthorized",
    403: "Forbidden",
    404: "Not Found",
    409: "Conflict",
    422: "Unprocessable Entity",
    429: "Too Many Requests",
    500: "Internal Server Error",
    503: "Service Unavailable",
}


def register_problem_handlers(app: FastAPI) -> None:
    """Register problem+json exception handlers for /v1 routes."""

    @app.exception_handler(ProblemException)
    async def handle_problem_exception(request: Request, exc: ProblemException) -> JSONResponse:
        return problem_response(
            request=request,
            status_code=exc.status_code,
            title=exc.title,
            detail=exc.detail,
            problem_type=exc.problem_type,
            code=exc.code,
            headers=exc.headers,
            errors=exc.errors,
        )

    @app.exception_handler(StarletteHTTPException)
    async def handle_starlette_http_exception(
        request: Request, exc: StarletteHTTPException
    ) -> JSONResponse:
        detail = exc.detail if isinstance(exc.detail, str) else str(exc.detail)
        headers: dict[str, str] | None = None
        if exc.headers:
            headers = {str(k): str(v) for k, v in exc.headers.items()}
        if exc.status_code == 405:
            openapi_fn = getattr(request.app, "openapi", None)
            if callable(openapi_fn):
                schema = openapi_fn()
                path_item = schema.get("paths", {}).get(request.url.path, {})
                if isinstance(path_item, dict):
                    http_methods = {"get", "post", "put", "patch", "delete", "options"}
                    methods = sorted(
                        m.upper() for m in path_item if m.lower() in http_methods
                    )
                    if methods:
                        headers = {**(headers or {}), "Allow": ", ".join(methods)}
        if request.url.path.startswith("/v1"):
            return problem_response(
                request=request,
                status_code=exc.status_code,
                title=_STATUS_TITLES.get(exc.status_code, "HTTP Error"),
                detail=detail,
                problem_type=f"https://sdlc.dev/problems/http-{exc.status_code}",
                headers=headers,
            )
        return JSONResponse(
            status_code=exc.status_code,
            content={"detail": exc.detail},
            headers=headers,
        )

    @app.exception_handler(HTTPException)
    async def handle_http_exception(request: Request, exc: HTTPException) -> JSONResponse:
        detail = exc.detail if isinstance(exc.detail, str) else str(exc.detail)
        headers: dict[str, str] | None = None
        if exc.headers:
            headers = {str(k): str(v) for k, v in exc.headers.items()}
        if exc.status_code == 405:
            openapi_fn = getattr(request.app, "openapi", None)
            if callable(openapi_fn):
                schema = openapi_fn()
                path_item = schema.get("paths", {}).get(request.url.path, {})
                if isinstance(path_item, dict):
                    http_methods = {"get", "post", "put", "patch", "delete", "options"}
                    methods = sorted(
                        m.upper() for m in path_item if m.lower() in http_methods
                    )
                    if methods:
                        headers = {**(headers or {}), "Allow": ", ".join(methods)}
        if request.url.path.startswith("/v1"):
            return problem_response(
                request=request,
                status_code=exc.status_code,
                title=_STATUS_TITLES.get(exc.status_code, "HTTP Error"),
                detail=detail,
                problem_type=f"https://sdlc.dev/problems/http-{exc.status_code}",
                headers=headers,
            )
        return JSONResponse(
            status_code=exc.status_code,
            content={"detail": exc.detail},
            headers=headers,
        )

    @app.exception_handler(RequestValidationError)
    async def handle_validation_error(
        request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        issues = tuple(
            ValidationIssue(
                loc=tuple(
                    part if isinstance(part, (str, int)) else str(part)
                    for part in err.get("loc", ())
                ),
                message=str(err.get("msg", "validation error")),
                type=str(err.get("type", "value_error")),
            )
            for err in exc.errors()
        )
        if request.url.path.startswith("/v1"):
            return problem_response(
                request=request,
                status_code=422,
                title="Request Validation Failed",
                detail="One or more request parameters or body fields failed validation.",
                problem_type="https://sdlc.dev/problems/validation-error",
                code="VALIDATION_ERROR",
                errors=issues,
            )
        sanitized: list[dict[str, Any]] = [
            {"loc": list(issue.loc), "msg": issue.message, "type": issue.type} for issue in issues
        ]
        return JSONResponse(status_code=422, content={"detail": sanitized})
