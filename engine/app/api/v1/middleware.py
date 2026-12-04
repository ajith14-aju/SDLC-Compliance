"""Rate limiting and Request-ID idempotency middleware for /v1 routes. @req REQ-022"""

from __future__ import annotations

import hashlib
import math
import time
from collections import deque
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from threading import Lock
from typing import Protocol

from fastapi import Request, Response
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.types import ASGIApp

from app.api.v1.errors import problem_response


@dataclass(frozen=True, slots=True)
class RateLimitDecision:
    """Result of evaluating one request against a rate-limit bucket."""

    allowed: bool
    limit: int
    remaining: int
    reset_epoch_seconds: int
    retry_after_seconds: int = 0


class RateLimiter(Protocol):
    """Rate-limit policy interface."""

    def check(self, key: str) -> RateLimitDecision:
        """Consume one unit for key and return the rate-limit decision."""


class SlidingWindowRateLimiter:
    """Thread-safe in-memory sliding-window rate limiter."""

    def __init__(
        self,
        *,
        max_requests: int = 120,
        window_seconds: float = 60.0,
        clock: Callable[[], float] | None = None,
    ) -> None:
        if max_requests < 1:
            raise ValueError("max_requests must be >= 1")
        if window_seconds <= 0:
            raise ValueError("window_seconds must be > 0")
        self._max_requests = max_requests
        self._window_seconds = window_seconds
        self._clock = clock or time.monotonic
        self._buckets: dict[str, deque[float]] = {}
        self._lock = Lock()

    def check(self, key: str) -> RateLimitDecision:
        """Record a request timestamp for key and enforce max_requests per window."""
        now = self._clock()
        cutoff = now - self._window_seconds
        with self._lock:
            bucket = self._buckets.setdefault(key, deque())
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()
            if len(bucket) >= self._max_requests:
                oldest = bucket[0]
                retry_after = max(1, math.ceil(oldest + self._window_seconds - now))
                reset_epoch = int(time.time()) + retry_after
                return RateLimitDecision(
                    allowed=False,
                    limit=self._max_requests,
                    remaining=0,
                    reset_epoch_seconds=reset_epoch,
                    retry_after_seconds=retry_after,
                )
            bucket.append(now)
            remaining = max(0, self._max_requests - len(bucket))
            reset_epoch = int(time.time() + self._window_seconds)
            return RateLimitDecision(
                allowed=True,
                limit=self._max_requests,
                remaining=remaining,
                reset_epoch_seconds=reset_epoch,
            )


@dataclass(frozen=True, slots=True)
class IdempotencyRecord:
    """Stored response for a Request-ID idempotent POST."""

    body_sha256: str
    status_code: int
    media_type: str
    content: bytes
    headers: dict[str, str]


class IdempotencyStore(Protocol):
    """Persistence contract for Request-ID idempotency records."""

    def get(self, key: str) -> IdempotencyRecord | None:
        """Return a stored record or None."""

    def put(self, key: str, record: IdempotencyRecord) -> None:
        """Persist an idempotency record."""


class InMemoryIdempotencyStore:
    """Thread-safe bounded in-memory idempotency cache."""

    def __init__(self, *, max_entries: int = 2048) -> None:
        self._max_entries = max_entries
        self._entries: dict[str, IdempotencyRecord] = {}
        self._order: deque[str] = deque()
        self._lock = Lock()

    def get(self, key: str) -> IdempotencyRecord | None:
        with self._lock:
            return self._entries.get(key)

    def put(self, key: str, record: IdempotencyRecord) -> None:
        with self._lock:
            if key not in self._entries:
                if len(self._order) >= self._max_entries:
                    evicted = self._order.popleft()
                    self._entries.pop(evicted, None)
                self._order.append(key)
            self._entries[key] = record


def _client_rate_limit_key(request: Request) -> str:
    """Derive a stable rate-limit bucket key without storing secrets."""
    auth_header = request.headers.get("Authorization", "")
    if auth_header:
        digest = hashlib.sha256(auth_header.encode("utf-8")).hexdigest()[:16]
        return f"token:{digest}"
    cert_sub = request.headers.get("X-Client-Cert-Subject", "").strip()
    cert_iss = request.headers.get("X-Client-Cert-Issuer", "").strip()
    if cert_sub and cert_iss:
        return f"mtls:{cert_iss}#{cert_sub}"
    host = request.client.host if request.client is not None else "unknown"
    return f"ip:{host}"


class V1ApiMiddleware(BaseHTTPMiddleware):
    """Apply rate limiting and Request-ID idempotency to /v1 routes."""

    def __init__(
        self,
        app: ASGIApp,
        *,
        rate_limiter: RateLimiter | None = None,
        idempotency_store: IdempotencyStore | None = None,
    ) -> None:
        super().__init__(app)
        self._rate_limiter = rate_limiter or SlidingWindowRateLimiter()
        self._idempotency_store = idempotency_store or InMemoryIdempotencyStore()

    async def dispatch(
        self,
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        if not request.url.path.startswith("/v1"):
            return await call_next(request)

        # 1. Rate limiting
        rl_key = _client_rate_limit_key(request)
        decision = self._rate_limiter.check(rl_key)
        rl_headers = {
            "X-RateLimit-Limit": str(decision.limit),
            "X-RateLimit-Remaining": str(decision.remaining),
            "X-RateLimit-Reset": str(decision.reset_epoch_seconds),
        }
        if not decision.allowed:
            return problem_response(
                request=request,
                status_code=429,
                title="Rate Limit Exceeded",
                detail=(
                    f"Rate limit of {decision.limit} requests per window exceeded. "
                    f"Retry after {decision.retry_after_seconds}s."
                ),
                problem_type="https://sdlc.dev/problems/rate-limit-exceeded",
                code="RATE_LIMIT_EXCEEDED",
                headers={
                    **rl_headers,
                    "Retry-After": str(decision.retry_after_seconds),
                },
            )

        # 2. Request-ID idempotency for POST mutations
        request_id = request.headers.get("Request-ID", "").strip()
        if request.method == "POST" and request_id:
            body_bytes = await request.body()
            body_sha256 = hashlib.sha256(body_bytes).hexdigest()
            idem_key = f"{rl_key}:{request.method}:{request.url.path}:{request_id}"
            existing = self._idempotency_store.get(idem_key)
            if existing is not None:
                if existing.body_sha256 != body_sha256:
                    return problem_response(
                        request=request,
                        status_code=409,
                        title="Idempotency Conflict",
                        detail=("Request-ID was already used with a different request payload."),
                        problem_type="https://sdlc.dev/problems/idempotency-conflict",
                        code="IDEMPOTENCY_CONFLICT",
                        headers=rl_headers,
                    )
                replay_headers = {
                    **existing.headers,
                    **rl_headers,
                    "Request-ID": request_id,
                    "X-Idempotent-Replay": "true",
                }
                return Response(
                    content=existing.content,
                    status_code=existing.status_code,
                    media_type=existing.media_type,
                    headers=replay_headers,
                )

            response = await call_next(request)
            if 200 <= response.status_code < 300 and not response.headers.get(
                "content-type", ""
            ).startswith("text/event-stream"):
                chunks: list[bytes] = []
                body_iterator = getattr(response, "body_iterator", None)
                if body_iterator is not None:
                    async for chunk in body_iterator:
                        chunks.append(chunk.encode("utf-8") if isinstance(chunk, str) else chunk)
                    payload = b"".join(chunks)
                else:
                    payload = getattr(response, "body", b"")
                saved_headers = {
                    k: v
                    for k, v in response.headers.items()
                    if k.lower() not in {"content-length", "transfer-encoding"}
                }
                media_type = response.media_type or "application/json"
                self._idempotency_store.put(
                    idem_key,
                    IdempotencyRecord(
                        body_sha256=body_sha256,
                        status_code=response.status_code,
                        media_type=media_type,
                        content=payload,
                        headers=saved_headers,
                    ),
                )
                merged_headers = {
                    **saved_headers,
                    **rl_headers,
                    "Request-ID": request_id,
                    "X-Idempotent-Replay": "false",
                }
                return Response(
                    content=payload,
                    status_code=response.status_code,
                    media_type=media_type,
                    headers=merged_headers,
                )

            for k, v in rl_headers.items():
                response.headers[k] = v
            response.headers["Request-ID"] = request_id
            return response

        response = await call_next(request)
        for k, v in rl_headers.items():
            response.headers[k] = v
        if request_id:
            response.headers["Request-ID"] = request_id
        return response
