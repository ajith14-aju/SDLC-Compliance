"""Versioned /v1 IDE API package."""

from app.api.v1.auth import (
    AuthenticatedSession,
    MTLSClientVerifier,
    StaticMTLSClientVerifier,
    StaticTokenVerifier,
    TokenVerifier,
    create_v1_authenticator,
)
from app.api.v1.errors import ProblemDetails, ProblemException, register_problem_handlers
from app.api.v1.middleware import (
    IdempotencyStore,
    InMemoryIdempotencyStore,
    RateLimiter,
    SlidingWindowRateLimiter,
    V1ApiMiddleware,
)
from app.api.v1.router import create_v1_router
from app.api.v1.service import DefaultEngineApiService

__all__ = [
    "AuthenticatedSession",
    "DefaultEngineApiService",
    "IdempotencyStore",
    "InMemoryIdempotencyStore",
    "MTLSClientVerifier",
    "ProblemDetails",
    "ProblemException",
    "RateLimiter",
    "SlidingWindowRateLimiter",
    "StaticMTLSClientVerifier",
    "StaticTokenVerifier",
    "TokenVerifier",
    "V1ApiMiddleware",
    "create_v1_authenticator",
    "create_v1_router",
    "register_problem_handlers",
]
