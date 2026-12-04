"""Five-stage evidence, independent judgment, and human feedback tests. @req REQ-030"""

from __future__ import annotations

from collections.abc import Sequence

from app.identity.principals import VerifiedPrincipal
from app.llm.judge import IndependentJudge, JudgeInput
from app.main import create_app
from app.orchestrator.trust_feedback import SQLAlchemyTrustFeedbackStore
from app.orchestrator.trust_pipeline import (
    EvidenceChecker,
    TrustFindingCandidate,
    TrustPipeline,
    TrustRunContext,
)
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.pool import StaticPool


class FakeTools:
    def __init__(self, findings: Sequence[TrustFindingCandidate]) -> None:
        self.findings = tuple(findings)

    def run(self, context: TrustRunContext) -> Sequence[TrustFindingCandidate]:
        del context
        return self.findings


class FakeCouncil:
    model_id = "producer/provider-model"

    def __init__(self, findings: Sequence[TrustFindingCandidate] = ()) -> None:
        self.findings = tuple(findings)

    def reason(
        self,
        context: TrustRunContext,
        deterministic_findings: Sequence[TrustFindingCandidate],
    ) -> Sequence[TrustFindingCandidate]:
        del context, deterministic_findings
        return self.findings


class FakeJudgeModel:
    model_ids = frozenset({"judge/provider-model"})
    primary_model_id = "judge/provider-model"

    def __init__(self, result: object) -> None:
        self.result = result
        self.requests: list[JudgeInput] = []

    def judge(self, request: JudgeInput) -> object:
        self.requests.append(request)
        return self.result


def _candidate(
    *,
    finding_id: str,
    producer_model_id: str = "producer/provider-model",
    line: int | None = 2,
    file: str | None = "src/api.py",
    requirement_id: str | None = None,
) -> TrustFindingCandidate:
    return TrustFindingCandidate(
        finding_id=finding_id,
        control_id="CTRL-SEC-001",
        claim="The handler fails to validate request ownership.",
        severity="high",
        producer_model_id=producer_model_id,
        file=file,
        line=line,
        snapshot_ref="git:abc123",
        requirement_id=requirement_id,
    )


def _store() -> SQLAlchemyTrustFeedbackStore:
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    store = SQLAlchemyTrustFeedbackStore(engine)
    store.create_schema()
    return store


def _context() -> TrustRunContext:
    return TrustRunContext(
        request_id="trust-run-1",
        workspace_id="workspace-1",
        snapshot_ref="git:abc123",
        repository_label="internal",
        snapshot={"src/api.py": "def handler():\n    return request.owner_id"},
        tool_outputs={},
        requirements={"REQ-014": "Only the owner may access the resource."},
    )


def test_fabricated_line_is_dropped_before_judging() -> None:
    fabricated = _candidate(finding_id="F-fabricated", line=20)
    judge_model = FakeJudgeModel(
        {"verdict": "supported", "rationale": "The evidence proves the claim."}
    )
    store = _store()
    pipeline = TrustPipeline(
        FakeTools((fabricated,)),
        FakeCouncil(),
        EvidenceChecker(),
        IndependentJudge(judge_model),
        store,
    )

    result = pipeline.run(_context())

    assert not result.findings
    assert result.dropped[0].finding_id == "F-fabricated"
    assert result.dropped[0].reason_code == "line_not_in_snapshot"
    assert result.metrics.dropped_for_no_evidence == 1
    assert result.mode == "local"
    assert result.authority == "advisory"
    assert not judge_model.requests


def test_judge_disagreement_downgrades_severity_and_routes_to_human() -> None:
    candidate = _candidate(finding_id="F-disputed")
    judge_model = FakeJudgeModel(
        {"verdict": "unsupported", "rationale": "The cited line does not show an access check."}
    )
    pipeline = TrustPipeline(
        FakeTools(()),
        FakeCouncil((candidate,)),
        EvidenceChecker(),
        IndependentJudge(judge_model),
        _store(),
    )

    result = pipeline.run(_context())

    finding = result.findings[0]
    assert finding.original_severity == "high"
    assert finding.severity == "needs review"
    assert finding.verdict == "unsupported"
    assert finding.human_review_required
    assert result.metrics.judge_disagreements == 1
    assert result.human_review[0].status == "pending"
    assert "request.owner_id" in judge_model.requests[0].evidence_snippet


def test_same_model_cannot_act_as_independent_judge() -> None:
    judge_model = FakeJudgeModel(
        {"verdict": "supported", "rationale": "This response must not be used."}
    )
    judge = IndependentJudge(judge_model)

    result = judge.review(
        JudgeInput(
            request_id="judge-run-1",
            finding_id="F-same-model",
            claim="Claim.",
            evidence_snippet="Verified evidence.",
        ),
        producer_model_id="judge/provider-model",
    )

    assert result.verdict == "uncertain"
    assert not judge_model.requests


def test_feedback_api_stores_verified_human_labels_and_updates_metrics() -> None:
    store = _store()
    store.register_findings(
        "workspace-1",
        (("F-feedback-1", "CTRL-SEC-001"), ("F-feedback-2", "CTRL-SEC-001")),
    )
    principal = VerifiedPrincipal(
        principal_id="oidc:example:reviewer-123",
        workspace_id="workspace-1",
        principal_type="human",
        roles=frozenset({"security_engineer"}),
    )
    app = create_app(feedback_store=store, authenticate=lambda: principal)
    client = TestClient(app)

    false_positive = client.post(
        "/feedback",
        json={
            "finding_id": "F-feedback-1",
            "feedback": "false_positive",
            "reason": "The confirmed behavior contradicts the finding.",
        },
    )
    assert false_positive.status_code == 200
    assert false_positive.json()["metrics"]["false_positive_rate_by_control"]["CTRL-SEC-001"] == 1.0
    assert false_positive.json()["record"]["principal_id"] == principal.principal_id

    accepted_risk = client.post(
        "/feedback",
        json={
            "finding_id": "F-feedback-2",
            "feedback": "accepted_risk",
            "reason": "The owner accepted the documented residual risk.",
        },
    )

    assert accepted_risk.status_code == 200
    assert accepted_risk.json()["metrics"]["false_positive_rate_by_control"]["CTRL-SEC-001"] == 0.5

    corrected_label = client.post(
        "/feedback",
        json={
            "finding_id": "F-feedback-1",
            "feedback": "accepted_risk",
            "reason": "The original label was reviewed and corrected.",
        },
    )
    assert corrected_label.status_code == 200
    assert (
        corrected_label.json()["metrics"]["false_positive_rate_by_control"]["CTRL-SEC-001"] == 0.0
    )

    other_workspace = VerifiedPrincipal(
        principal_id="oidc:example:other-reviewer",
        workspace_id="workspace-2",
        principal_type="human",
        roles=frozenset({"security_engineer"}),
    )
    other_client = TestClient(
        create_app(feedback_store=store, authenticate=lambda: other_workspace)
    )
    cross_workspace = other_client.post(
        "/feedback",
        json={
            "finding_id": "F-feedback-1",
            "feedback": "false_positive",
            "reason": "Cross-workspace lookup must not disclose findings.",
        },
    )
    assert cross_workspace.status_code == 404


def test_app_factory_requires_feedback_store_and_auth_together() -> None:
    store = _store()

    try:
        create_app(feedback_store=store)
    except ValueError as error:
        assert "verified authentication" in str(error)
    else:
        raise AssertionError("feedback router must not be mounted without verified auth")


def test_feedback_api_rejects_principal_without_a_reviewer_role() -> None:
    store = _store()
    store.register_findings("workspace-1", (("F-review", "CTRL-SEC-001"),))
    principal = VerifiedPrincipal(
        principal_id="oidc:example:developer-123",
        workspace_id="workspace-1",
        principal_type="human",
    )
    client = TestClient(create_app(feedback_store=store, authenticate=lambda: principal))

    response = client.post(
        "/feedback",
        json={
            "finding_id": "F-review",
            "feedback": "false_positive",
            "reason": "Needs a reviewer role.",
        },
    )

    assert response.status_code == 403
