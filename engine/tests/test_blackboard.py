"""Blackboard isolation, validated writes, replay, and retention contract tests. @req REQ-020"""

from __future__ import annotations

import json
import os
import uuid
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from alembic import command
from alembic.config import Config
from app.ledger.hashchain import JsonlLedger
from app.ledger.signing import LocalDevSigner
from app.memory.blackboard import CouncilBlackboard
from app.memory.central_update_agent import CentralMemoryUpdateAgent
from app.memory.models import BlackboardVersion, BlackboardWriteRejection
from app.memory.repository import (
    CouncilPrincipal,
    SQLAlchemyBlackboardRepository,
    Tier0SQLiteStore,
    Tier1PostgresStore,
)
from app.memory.validated_write import CouncilProposal, ValidatedProposal, ValidatedWriteService
from hypothesis import given, settings
from hypothesis import strategies as st
from sqlalchemy import create_engine, select, text
from sqlalchemy.engine import make_url
from sqlalchemy.orm import Session


@pytest.fixture(params=["sqlite", "postgres"])
def store(
    request: pytest.FixtureRequest, tmp_path: Path
) -> Iterator[SQLAlchemyBlackboardRepository]:
    """Run the same behavioral contract against SQLite and configured PostgreSQL."""
    if request.param == "sqlite":
        repository: SQLAlchemyBlackboardRepository = Tier0SQLiteStore(
            str(tmp_path / "blackboard.sqlite3"), snapshot_interval=3
        )
        repository.create_schema()
        yield repository
        repository.engine.dispose()
        return

    url = os.environ.get("SDLC_BLACKBOARD_POSTGRES_URL")
    if not url:
        pytest.skip("set SDLC_BLACKBOARD_POSTGRES_URL to run PostgreSQL contract tests")
    schema = f"bb_test_{uuid.uuid4().hex}"
    admin_engine = create_engine(url)
    with admin_engine.begin() as connection:
        connection.execute(text(f'CREATE SCHEMA "{schema}"'))
    scoped_url = make_url(url).update_query_dict({"options": f"-csearch_path={schema}"})
    repository = Tier1PostgresStore(
        scoped_url.render_as_string(hide_password=False), snapshot_interval=3
    )
    migration_config = Config(str(Path(__file__).resolve().parents[1] / "alembic.ini"))
    migration_url = scoped_url.render_as_string(hide_password=False).replace("%", "%%")
    migration_config.set_main_option("sqlalchemy.url", migration_url)
    command.upgrade(migration_config, "head")
    try:
        yield repository
    finally:
        repository.engine.dispose()
        with admin_engine.begin() as connection:
            connection.execute(text(f'DROP SCHEMA "{schema}" CASCADE'))
        admin_engine.dispose()


def proposal(**overrides: Any) -> dict[str, Any]:
    """Build a minimal valid central-memory proposal."""
    return {
        "what": {
            "requirements": [
                {
                    "req_id": "REQ-001",
                    "business_goal_id": "GOAL-001",
                    "text": "The requirement is supported by its business goal.",
                    "priority": 2,
                    "acceptance_criteria": ["p95 latency is <= 200 ms."],
                }
            ]
        },
        "why": "The requirement is supported by verified evidence.",
        "evidence": ["evidence://run/1"],
        **overrides,
    }


def seed_business_goal(store: SQLAlchemyBlackboardRepository) -> None:
    """Create the linked goal through a non-requirements central writer."""
    principal = CouncilPrincipal(council_id="product-owner", agent_id="goal-author")
    writer = ValidatedWriteService(CentralMemoryUpdateAgent(store), frozenset({"product-owner"}))
    writer.submit(
        principal,
        {
            "what": {"business_goals": {"GOAL-001": {"description": "Improve feedback"}}},
            "why": "Record the approved business goal.",
            "evidence": ["evidence://goal/1"],
        },
    )


def test_direct_central_write_is_not_exposed_and_private_namespaces_are_isolated(
    store: SQLAlchemyBlackboardRepository,
) -> None:
    requirements = CouncilPrincipal(council_id="requirements", agent_id="agent-r1")
    design = CouncilPrincipal(council_id="design", agent_id="agent-d1")
    requirements_board = CouncilBlackboard(store, requirements)
    design_board = CouncilBlackboard(store, design)

    requirements_board.write_private({"draft": "one"}, "working note", ("evidence://1",))
    assert requirements_board.get_latest_private() is not None
    assert design_board.get_latest_private() is None
    assert not hasattr(requirements_board, "write_central")
    assert not hasattr(store, "write_central")
    with pytest.raises(AttributeError):
        central_writer = "write_central"
        getattr(requirements_board, central_writer)({"direct": True})
    with pytest.raises(PermissionError, match="only the central memory update agent"):
        store._append_central(
            council_id=requirements.council_id,
            actor_id=requirements.agent_id,
            what={"direct": True},
            why="bypass attempt",
            evidence=("evidence://direct",),
        )

    update_agent = CentralMemoryUpdateAgent(store)
    seed_business_goal(store)
    writer = ValidatedWriteService(update_agent, frozenset({"requirements"}))
    writer.submit_requirements(
        requirements,
        "GOAL-001",
        [
            {
                "text": "The requirement is supported by its business goal.",
                "priority": 2,
                "acceptance_criteria": ["p95 latency is <= 200 ms."],
            }
        ],
        why="The requirement is supported by verified evidence.",
        evidence=("evidence://run/1",),
    )
    assert requirements_board.get_latest_central() is not None
    assert store.get_latest_private(design) is None


def test_missing_reason_schema_error_and_unauthorized_council_are_rejected(
    store: SQLAlchemyBlackboardRepository,
) -> None:
    board = CouncilPrincipal(council_id="requirements", agent_id="agent-r1")
    seed_business_goal(store)
    writer = ValidatedWriteService(CentralMemoryUpdateAgent(store), frozenset({"requirements"}))

    with pytest.raises(ValueError, match="why"):
        writer.submit(board, proposal(why=" \t "))
    with pytest.raises(ValueError, match="evidence"):
        writer.submit(board, proposal(evidence=()))
    with pytest.raises(ValueError, match="unexpected"):
        writer.submit(board, proposal(unexpected="not allowed"))
    with pytest.raises(PermissionError, match="not authorized"):
        writer.submit(CouncilPrincipal("unknown", "agent-x"), proposal())
    with pytest.raises(ValueError, match="submit_requirements"):
        writer.submit(board, proposal())
    latest = store.get_latest_central()
    assert latest is not None
    assert "requirements" not in latest.state
    with Session(store.engine) as session:
        rejected = list(session.scalars(select(BlackboardWriteRejection)))
    assert len(rejected) == 5
    assert {row.rejection_code for row in rejected} == {
        "schema_validation_failed",
        "unauthorized_council",
        "requirement_assignment_required",
    }


def test_requirement_ids_require_an_existing_goal_and_are_sequential(
    store: SQLAlchemyBlackboardRepository,
) -> None:
    principal = CouncilPrincipal(council_id="requirements", agent_id="agent-r1")
    seed_business_goal(store)
    writer = ValidatedWriteService(CentralMemoryUpdateAgent(store), frozenset({"requirements"}))
    draft = {
        "text": "The system has a measurable response time.",
        "priority": 2,
        "acceptance_criteria": ["p95 latency is <= 200 ms."],
    }

    with pytest.raises(ValueError, match="business goal"):
        writer.submit_requirements(
            principal,
            "GOAL-MISSING",
            [draft],
            why="Add a requirement.",
            evidence=("evidence://requirement/1",),
        )
    latest = store.get_latest_central()
    assert latest is not None
    assert "requirements" not in latest.state

    with pytest.raises(ValueError, match="comparator, number, and unit"):
        writer.submit_requirements(
            principal,
            "GOAL-001",
            [{**draft, "acceptance_criteria": ["Users can sign in."]}],
            why="Add a requirement.",
            evidence=("evidence://requirement/unmeasurable",),
        )
    latest = store.get_latest_central()
    assert latest is not None
    assert "requirements" not in latest.state

    first = writer.submit_requirements(
        principal,
        "GOAL-001",
        [draft],
        why="Add a requirement.",
        evidence=("evidence://requirement/1",),
    )
    second = writer.submit_requirements(
        principal,
        "GOAL-001",
        [{**draft, "text": "The system has a second measurable response time."}],
        why="Add another requirement.",
        evidence=("evidence://requirement/2",),
    )

    assert first is not None
    assert second is not None
    assert [item["req_id"] for item in first.state["requirements"]] == ["REQ-001"]
    assert [item["req_id"] for item in second.state["requirements"]] == ["REQ-001", "REQ-002"]
    assert all(item["business_goal_id"] == "GOAL-001" for item in second.state["requirements"])


def test_design_ids_require_linked_requirements_and_are_sequential(
    store: SQLAlchemyBlackboardRepository,
) -> None:
    product_owner = CouncilPrincipal("product-owner", "goal-author")
    design_principal = CouncilPrincipal("design", "design-agent")
    writer = ValidatedWriteService(
        CentralMemoryUpdateAgent(store),
        frozenset({"product-owner", "design"}),
    )
    writer.submit(
        product_owner,
        {
            "what": {
                "requirements": [
                    {
                        "req_id": "REQ-014",
                        "business_goal_id": "GOAL-IDENTITY",
                        "text": "Bind approvals to verified principals.",
                    }
                ]
            },
            "why": "Seed the project requirement baseline.",
            "evidence": ["docs/requirements/REQ-014.md"],
        },
    )
    design = {
        "title": "Single-use token lifecycle",
        "summary": "Consume each authentication token exactly once.",
        "requirement_ids": ["REQ-014"],
        "evidence": ["docs/design.md:12"],
    }

    with pytest.raises(ValueError, match="submit_designs"):
        writer.submit(
            design_principal,
            {
                "what": {"designs": [design]},
                "why": "Direct design write.",
                "evidence": ["docs/design.md:12"],
            },
        )
    with pytest.raises(ValueError, match="central memory"):
        writer.submit_designs(
            design_principal,
            [{**design, "requirement_ids": ["REQ-099"]}],
            why="Design with an unknown requirement.",
        )

    first = writer.submit_designs(
        design_principal,
        [design],
        why="Record the linked design decision.",
    )
    second = writer.submit_designs(
        design_principal,
        [{**design, "title": "Token replay validation"}],
        why="Record another linked design decision.",
    )

    assert [item["des_id"] for item in first.state["designs"]] == ["DES-01"]
    assert [item["des_id"] for item in second.state["designs"]] == ["DES-01", "DES-02"]
    assert all(item["requirement_ids"] == ["REQ-014"] for item in second.state["designs"])


def test_diff_snapshots_and_replay_produce_original_state(
    store: SQLAlchemyBlackboardRepository,
) -> None:
    principal = CouncilPrincipal(council_id="testing", agent_id="agent-t1")
    board = CouncilBlackboard(store, principal)
    expected: dict[str, Any] = {}
    versions = []
    updates: list[dict[str, Any]] = [
        {"a": 1},
        {"b": 2},
        {"a": 3, "c": True},
        {"b": None},
    ]

    for update in updates:
        expected.update(update)
        version = board.write_private(update, "test change", ("evidence://test",))
        versions.append(version)
        assert version.state == expected
        assert board.replay_private(version.created_at) == expected

    assert versions[0].snapshot == {"a": 1}
    assert versions[2].snapshot == {"a": 3, "b": 2, "c": True}
    assert board.diff_private(1, 3) == {
        "set": {"a": 3, "b": 2, "c": True},
        "delete": [],
    }


@settings(max_examples=30, deadline=None)
@given(
    st.lists(
        st.dictionaries(
            st.text(min_size=1, max_size=8),
            st.integers(min_value=-(2**53 - 1), max_value=2**53 - 1),
            max_size=5,
        ),
        min_size=1,
        max_size=20,
    )
)
def test_any_write_sequence_replays_each_version_exactly(updates: Any) -> None:
    """Property: replay after every append equals that version's complete state."""
    _assert_write_sequence_replays(updates)


def _assert_write_sequence_replays(updates: list[dict[str, int]]) -> None:
    """Assert replay matches each complete state in one generated write sequence."""
    repository = Tier0SQLiteStore(":memory:", snapshot_interval=4)
    repository.create_schema()
    principal = CouncilPrincipal(council_id=f"property-{uuid.uuid4().hex}", agent_id="hypothesis")
    board = CouncilBlackboard(repository, principal)
    expected: dict[str, Any] = {}
    try:
        for update in updates:
            expected.update(update)
            version = board.write_private(update, "property test update", ("evidence://property",))
            assert version.state == expected
            assert board.replay_private(version.created_at) == expected
    finally:
        repository.engine.dispose()


def test_retention_preserves_ledger_referenced_versions(
    store: SQLAlchemyBlackboardRepository,
) -> None:
    principal = CouncilPrincipal(council_id="audit", agent_id="agent-a1")
    for number in range(1, 8):
        store.write_private(
            principal,
            {"number": number},
            "retention test",
            ("evidence://retention",),
            ledger_ref="ledger://entry/2" if number == 2 else None,
        )

    store.set_retention_depth(principal.council_id, 2)

    with Session(store.engine) as session:
        rows = list(
            session.scalars(
                select(BlackboardVersion).where(
                    BlackboardVersion.scope == "private",
                    BlackboardVersion.namespace_id == principal.council_id,
                )
            )
        )
    assert any(row.version_number == 2 and row.ledger_ref == "ledger://entry/2" for row in rows)
    assert store.get_private_version(principal, 2).state == {"number": 2}
    assert store.get_private_version(principal, 7).state == {"number": 7}
    assert store.get_latest_private(principal) is not None
    with pytest.raises(LookupError):
        store.get_private_version(principal, 1)


def test_private_write_cannot_cross_council_boundary(
    store: SQLAlchemyBlackboardRepository,
) -> None:
    first = CouncilPrincipal(council_id="security", agent_id="agent-s1")
    second = CouncilPrincipal(council_id="release", agent_id="agent-r1")
    CouncilBlackboard(store, first).write_private(
        {"private": True}, "isolated note", ("evidence://private",)
    )
    with pytest.raises(LookupError):
        store.get_private_version(second, 1)


def test_central_commit_is_linked_to_a_verified_ledger_entry(tmp_path: Path) -> None:
    repository = Tier0SQLiteStore(str(tmp_path / "central.sqlite3"))
    repository.create_schema()
    signer = LocalDevSigner(tmp_path / "signing-key.json")
    ledger = JsonlLedger(tmp_path / "ledger.jsonl", signer)
    writer = CentralMemoryUpdateAgent(repository, ledger=ledger)
    proposal = ValidatedProposal(
        council_id="requirements",
        actor_id="principal:requirements-author",
        proposal=CouncilProposal(
            what={"requirements": [{"req_id": "REQ-001"}]},
            why="Commit a validated requirement with verifiable evidence.",
            evidence=("sha256:" + "a" * 64,),
        ),
    )

    version = writer.commit(proposal)
    entries = ledger.read_verified_entries({signer.key_id: signer.public_key})
    record = json.loads(entries[0].canonical_record)
    ledger_data = record["payload"]["data"]

    assert version.ledger_ref == entries[0].entry_hash
    assert version.council_id == "requirements"
    assert ledger_data["version_number"] == version.version_number
    assert ledger_data["version_sha256"]
    repository.engine.dispose()
