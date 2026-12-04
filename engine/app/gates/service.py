"""Gate evaluation and fail-closed outage handling. @req REQ-006
@req REQ-031
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from datetime import UTC, datetime
from typing import Literal, Protocol

from pydantic import BaseModel, ConfigDict, Field

from app.json_types import JsonObject
from app.ledger.hashchain import LedgerSink
from app.notify.channels import NotificationEvent
from app.notify.delivery_log import DeliveryResult, NotificationDeliveryService
from app.notify.routing import (
    NotificationCategory,
    NotificationRouter,
    NotificationRoutingError,
)
from app.policy.base import Decision

GateMode = Literal["local", "ci", "server"]
GateTransition = Literal["analysis", "merge", "promotion"]
GateCategory = Literal["security", "release", "low_risk_advisory"]
GateAction = Literal["Block", "Warn", "Info"]


class EngineUnavailable(RuntimeError):
    """A transport-level failure from the authoritative engine, without payload contents."""

    def __init__(self, reason_code: str) -> None:
        if not reason_code.strip():
            raise ValueError("reason_code is required")
        self.reason_code = reason_code
        super().__init__("governance engine unavailable")


class GateCheck(BaseModel):
    """Deterministic control result evaluated at one state transition."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    control_id: str = Field(pattern=r"^CTRL-[A-Z0-9]+-[0-9]{3}$")
    title: str = Field(min_length=1, max_length=500)
    passed: bool
    policy_action: Decision
    required_check: bool = False
    details: tuple[str, ...] = Field(min_length=1)
    evidence_refs: tuple[str, ...] = Field(min_length=1)
    file_paths: tuple[str, ...] = ()


class GateCheckResult(BaseModel):
    """Final Block/Warn/Info projection for one control at this transition."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    control_id: str = Field(pattern=r"^CTRL-[A-Z0-9]+-[0-9]{3}$")
    title: str
    action: GateAction
    passed: bool
    details: tuple[str, ...]
    evidence_refs: tuple[str, ...]


class GateTransitionReport(BaseModel):
    """Auditable status for one stage transition, including notification outcomes."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    run_id: str
    mode: GateMode
    authority: Literal[
        "ADVISORY - NOT THE GATE",
        "AUTHORITATIVE - CI GATE",
        "AUTHORITATIVE - SERVER GATE",
    ]
    transition: GateTransition
    category: GateCategory
    decision: GateAction
    controls: tuple[GateCheckResult, ...]
    notifications: tuple[DeliveryResult, ...] = ()
    notification_errors: tuple[str, ...] = ()
    break_glass: Literal["not_required", "required"] = "not_required"


class GateRunner(Protocol):
    """Engine boundary called once for every stage transition."""

    def evaluate(self, run_id: str, transition: GateTransition) -> Sequence[GateCheck]:
        """Return deterministic, evidence-bearing control outcomes."""


class GateService:
    """Project engine results into merge/promotion decisions and owner notifications."""

    def __init__(
        self,
        ledger: LedgerSink,
        router: NotificationRouter,
        notifications: NotificationDeliveryService,
        *,
        now_provider: Callable[[], datetime] | None = None,
    ) -> None:
        self._ledger = ledger
        self._router = router
        self._notifications = notifications
        self._now_provider = now_provider or (lambda: datetime.now(UTC))

    def transition(
        self,
        *,
        run_id: str,
        mode: GateMode,
        transition: GateTransition,
        category: GateCategory,
        runner: GateRunner,
        unavailable_control_id: str,
    ) -> GateTransitionReport:
        """Evaluate one transition, failing closed for security/release merge gates."""
        try:
            checks = tuple(runner.evaluate(run_id, transition))
        except EngineUnavailable as error:
            return self._engine_unavailable(
                run_id=run_id,
                mode=mode,
                transition=transition,
                category=category,
                control_id=unavailable_control_id,
                reason_code=error.reason_code,
            )
        if len({item.control_id for item in checks}) != len(checks):
            raise ValueError("a gate transition cannot contain duplicate control IDs")

        authoritative = mode in {"ci", "server"}
        can_block = authoritative and transition in {"merge", "promotion"}
        results = tuple(_project(item, can_block=can_block) for item in checks)
        decision = _overall_action(results)
        report = GateTransitionReport(
            run_id=run_id,
            mode=mode,
            authority=_authority(mode),
            transition=transition,
            category=category,
            decision=decision,
            controls=results,
        )
        return self._notify_blocking_controls(report, checks)

    def _engine_unavailable(
        self,
        *,
        run_id: str,
        mode: GateMode,
        transition: GateTransition,
        category: GateCategory,
        control_id: str,
        reason_code: str,
    ) -> GateTransitionReport:
        if not run_id.strip() or not control_id.strip():
            raise ValueError("run ID and control ID are required")
        now = self._now()
        event_data: JsonObject = {
            "run_id": run_id,
            "transition": transition,
            "category": category,
            "control_id": control_id,
            "reason_code": reason_code,
            "action": "fail_closed" if category != "low_risk_advisory" else "warn",
        }
        event_hash = self._ledger.append(
            "gate_engine_unavailable",
            event_data,
            now.isoformat(),
            actor="ci-gate-service" if mode == "ci" else "gate-service",
            reasoning="Engine availability failure recorded at state-transition boundary.",
        )
        break_glass: Literal["not_required", "required"] = "not_required"
        if category in {"security", "release"}:
            break_glass = "required"
            self._ledger.append(
                "break_glass_required",
                {
                    "run_id": run_id,
                    "transition": transition,
                    "control_id": control_id,
                    "failure_entry_hash": f"sha256:{event_hash}",
                    "reason_code": reason_code,
                    "expiry_required": True,
                    "independent_human_approval_required": True,
                },
                now.isoformat(),
                actor="gate-service",
                reasoning="Fail-closed outage requires a separate verified break-glass process.",
            )
        authoritative = mode in {"ci", "server"}
        block = (
            authoritative
            and transition in {"merge", "promotion"}
            and category in {"security", "release"}
        )
        result = GateCheckResult(
            control_id=control_id,
            title="Governance engine availability",
            action="Block" if block else "Warn",
            passed=False,
            details=("governance engine unavailable; no prior or local result was substituted",),
            evidence_refs=(f"sha256:{event_hash}",),
        )
        report = GateTransitionReport(
            run_id=run_id,
            mode=mode,
            authority=_authority(mode),
            transition=transition,
            category=category,
            decision=result.action,
            controls=(result,),
            break_glass=break_glass,
        )
        if block:
            synthetic = GateCheck(
                control_id=control_id,
                title=result.title,
                passed=False,
                policy_action="block",
                required_check=True,
                details=result.details,
                evidence_refs=result.evidence_refs,
            )
            return self._notify_blocking_controls(report, (synthetic,))
        return report

    def _notify_blocking_controls(
        self,
        report: GateTransitionReport,
        checks: Sequence[GateCheck],
    ) -> GateTransitionReport:
        blocked_ids = {item.control_id for item in report.controls if item.action == "Block"}
        if not blocked_ids:
            return report
        deliveries: list[DeliveryResult] = []
        errors: list[str] = []
        for check in checks:
            if check.control_id not in blocked_ids:
                continue
            try:
                targets = self._router.route(
                    control_ids=(check.control_id,),
                    file_paths=check.file_paths,
                    category=_notification_category(report.category),
                )
            except NotificationRoutingError as error:
                errors.append(f"{check.control_id}: {error}")
                continue
            event = NotificationEvent(
                event_id=f"{report.run_id}:{report.transition}:{check.control_id}",
                run_id=report.run_id,
                control_ids=(check.control_id,),
                authority=report.authority,
                summary=f"{report.transition.title()} blocked: unmet control {check.control_id}.",
                evidence_link=check.evidence_refs[0],
            )
            deliveries.extend(self._notifications.deliver(event, targets))
        return report.model_copy(
            update={
                "notifications": tuple(deliveries),
                "notification_errors": tuple(errors),
            }
        )

    def _now(self) -> datetime:
        value = self._now_provider()
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("gate-service clock must return an aware datetime")
        return value


def _project(check: GateCheck, *, can_block: bool) -> GateCheckResult:
    if check.passed:
        action: GateAction = "Info"
    elif can_block and (check.required_check or check.policy_action == "block"):
        action = "Block"
    elif check.policy_action == "info":
        action = "Info"
    else:
        action = "Warn"
    return GateCheckResult(
        control_id=check.control_id,
        title=check.title,
        action=action,
        passed=check.passed,
        details=check.details,
        evidence_refs=check.evidence_refs,
    )


def _overall_action(results: Sequence[GateCheckResult]) -> GateAction:
    if any(item.action == "Block" for item in results):
        return "Block"
    if any(item.action == "Warn" for item in results):
        return "Warn"
    return "Info"


def _notification_category(category: GateCategory) -> NotificationCategory:
    if category == "low_risk_advisory":
        return "general"
    return category


def _authority(
    mode: GateMode,
) -> Literal[
    "ADVISORY - NOT THE GATE",
    "AUTHORITATIVE - CI GATE",
    "AUTHORITATIVE - SERVER GATE",
]:
    if mode == "local":
        return "ADVISORY - NOT THE GATE"
    if mode == "server":
        return "AUTHORITATIVE - SERVER GATE"
    return "AUTHORITATIVE - CI GATE"
