"""Add workspace-scoped trust findings and append-only feedback. @req REQ-030"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0003_trust_feedback"
down_revision = "0002_test_embeddings"
branch_labels = None
depends_on = None


def upgrade() -> None:
    """Create the feedback registry and policy-protected append-only records."""
    op.create_table(
        "trust_finding_registry",
        sa.Column("workspace_id", sa.String(length=200), primary_key=True),
        sa.Column("finding_id", sa.String(length=200), primary_key=True),
        sa.Column("control_id", sa.String(length=100), nullable=False),
        sa.CheckConstraint("length(trim(control_id)) > 0"),
        sa.UniqueConstraint(
            "workspace_id",
            "finding_id",
            "control_id",
            name="uq_trust_finding_registry_workspace_finding_control",
        ),
    )
    op.create_index(
        "ix_trust_finding_registry_control",
        "trust_finding_registry",
        ["workspace_id", "control_id"],
    )
    op.create_table(
        "trust_feedback",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("workspace_id", sa.String(length=200), nullable=False),
        sa.Column("finding_id", sa.String(length=200), nullable=False),
        sa.Column("control_id", sa.String(length=100), nullable=False),
        sa.Column("feedback", sa.String(length=32), nullable=False),
        sa.Column("reason", sa.String(length=4000), nullable=False),
        sa.Column("principal_id", sa.String(length=500), nullable=False),
        sa.Column("recorded_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("feedback IN ('false_positive', 'accepted_risk')"),
        sa.CheckConstraint("length(trim(reason)) > 0"),
        sa.ForeignKeyConstraint(
            ["workspace_id", "finding_id", "control_id"],
            [
                "trust_finding_registry.workspace_id",
                "trust_finding_registry.finding_id",
                "trust_finding_registry.control_id",
            ],
            ondelete="RESTRICT",
        ),
    )
    op.create_index(
        "ix_trust_feedback_workspace_finding",
        "trust_feedback",
        ["workspace_id", "finding_id", "id"],
    )
    if op.get_bind().dialect.name == "postgresql":
        op.execute(
            """
            DO $$
            BEGIN
              IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'sdlc_feedback_writer') THEN
                CREATE ROLE sdlc_feedback_writer NOLOGIN;
              END IF;
            END
            $$
            """
        )
        op.execute("REVOKE ALL ON trust_finding_registry, trust_feedback FROM PUBLIC")
        op.execute(
            "GRANT SELECT, INSERT ON trust_finding_registry, trust_feedback TO sdlc_feedback_writer"
        )
        op.execute("GRANT USAGE, SELECT ON SEQUENCE trust_feedback_id_seq TO sdlc_feedback_writer")
        for table in ("trust_finding_registry", "trust_feedback"):
            op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
            op.execute(
                f"""
                CREATE POLICY {table}_workspace_isolation ON {table}
                FOR ALL TO sdlc_feedback_writer
                USING (workspace_id = current_setting('sdlc.workspace_id', true))
                WITH CHECK (workspace_id = current_setting('sdlc.workspace_id', true))
                """
            )


def downgrade() -> None:
    """Remove trust feedback tables and their workspace policies."""
    if op.get_bind().dialect.name == "postgresql":
        op.execute("DROP POLICY IF EXISTS trust_feedback_workspace_isolation ON trust_feedback")
        op.execute(
            "DROP POLICY IF EXISTS trust_finding_registry_workspace_isolation "
            "ON trust_finding_registry"
        )
    op.drop_index("ix_trust_feedback_workspace_finding", table_name="trust_feedback")
    op.drop_table("trust_feedback")
    op.drop_index("ix_trust_finding_registry_control", table_name="trust_finding_registry")
    op.drop_table("trust_finding_registry")
