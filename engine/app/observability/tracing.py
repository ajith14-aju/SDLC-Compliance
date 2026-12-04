"""W3C TraceContext/OpenTelemetry spans and self-hosted Langfuse tracing. @req REQ-022"""

from __future__ import annotations

import re
import secrets
import time
from dataclasses import dataclass, field
from threading import Lock
from typing import Literal

from app.egress.redact import Redactor

_TRACEPARENT_RE = re.compile(
    r"^00-([0-9a-f]{32})-([0-9a-f]{16})-([0-9a-f]{2})$"
)


@dataclass(frozen=True, slots=True)
class TraceContext:
    """Parsed W3C traceparent context for extension -> engine -> council -> LLM spans."""

    trace_id: str
    parent_span_id: str
    trace_flags: str = "01"


@dataclass(frozen=True, slots=True)
class SpanRecord:
    """OpenTelemetry-compatible span record."""

    trace_id: str
    span_id: str
    parent_span_id: str | None
    service: Literal["extension", "engine", "council", "llm"]
    name: str
    start_ns: int
    end_ns: int
    attributes: dict[str, str | int | float | bool] = field(default_factory=dict)

    @property
    def duration_ms(self) -> float:
        return round((self.end_ns - self.start_ns) / 1_000_000.0, 3)


def parse_traceparent(header: str | None) -> TraceContext | None:
    """Parse a W3C traceparent header, returning None if missing or malformed."""
    if not header:
        return None
    match = _TRACEPARENT_RE.fullmatch(header.strip().lower())
    if match is None:
        return None
    trace_id, span_id, flags = match.groups()
    if trace_id == "0" * 32 or span_id == "0" * 16:
        return None
    return TraceContext(trace_id=trace_id, parent_span_id=span_id, trace_flags=flags)


def format_traceparent(trace_id: str, span_id: str, trace_flags: str = "01") -> str:
    """Format a W3C traceparent header."""
    return f"00-{trace_id}-{span_id}-{trace_flags}"


def start_span(
    *,
    service: Literal["extension", "engine", "council", "llm"],
    name: str,
    parent: TraceContext | None = None,
    attributes: dict[str, str | int | float | bool] | None = None,
) -> tuple[TraceContext, SpanRecord]:
    """Create a child TraceContext and finished/stamped SpanRecord."""
    trace_id = parent.trace_id if parent is not None else secrets.token_hex(16)
    span_id = secrets.token_hex(8)
    now_ns = time.time_ns()
    record = SpanRecord(
        trace_id=trace_id,
        span_id=span_id,
        parent_span_id=parent.parent_span_id if parent is not None else None,
        service=service,
        name=name,
        start_ns=now_ns,
        end_ns=now_ns,
        attributes=dict(attributes or {}),
    )
    return TraceContext(trace_id=trace_id, parent_span_id=span_id), record


@dataclass(frozen=True, slots=True)
class LangfuseTraceEvent:
    """Self-hosted Langfuse prompt/output observation."""

    trace_id: str
    span_name: str
    model_id: str
    mode: Literal["local", "server", "modelB"]
    prompt_text: str
    output_text: str
    tokens: int
    cost_usd: float
    redacted: bool


class LangfuseSelfHostedTracer:
    """Self-hosted Langfuse tracer that always redacts prompts/outputs in Model B."""

    def __init__(
        self,
        *,
        host_url: str = "http://127.0.0.1:3000",
        placeholder_key: bytes | None = None,
        redactor: Redactor | None = None,
    ) -> None:
        self.host_url = host_url
        self._redactor = redactor or Redactor(placeholder_key or secrets.token_bytes(32))
        self._events: list[LangfuseTraceEvent] = []
        self._lock = Lock()

    def record(
        self,
        *,
        trace_id: str,
        span_name: str,
        model_id: str,
        mode: Literal["local", "server", "modelB"],
        prompt_text: str,
        output_text: str,
        tokens: int,
        cost_usd: float,
    ) -> LangfuseTraceEvent:
        """Record a prompt/output trace, applying Redactor in Model B mode."""
        should_redact = mode == "modelB"
        safe_prompt = self._redactor.redact(prompt_text).text if should_redact else prompt_text
        safe_output = self._redactor.redact(output_text).text if should_redact else output_text
        event = LangfuseTraceEvent(
            trace_id=trace_id,
            span_name=span_name,
            model_id=model_id,
            mode=mode,
            prompt_text=safe_prompt,
            output_text=safe_output,
            tokens=tokens,
            cost_usd=cost_usd,
            redacted=should_redact,
        )
        with self._lock:
            self._events.append(event)
        return event

    def events(self) -> tuple[LangfuseTraceEvent, ...]:
        """Return recorded trace events."""
        with self._lock:
            return tuple(self._events)
