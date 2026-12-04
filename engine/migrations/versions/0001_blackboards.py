"""Create isolated private and central blackboard versions."""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0001_blackboards"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    """Create blackboard tables and PostgreSQL namespace/role protections."""
    op.create_table(
        "blackboard_versions",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("scope", sa.String(length=16), nullable=False),
        sa.Column("namespace_id", sa.String(length=200), nullable=False),
        sa.Column("council_id", sa.String(length=100), nullable=True),
        sa.Column("version_number", sa.Integer(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("actor_id", sa.String(length=200), nullable=False),
        sa.Column("reason", sa.String(length=2000), nullable=False),
        sa.Column("evidence", sa.JSON(), nullable=False),
        sa.Column("changes", sa.JSON(), nullable=False),
        sa.Column("snapshot", sa.JSON(), nullable=True),
        sa.Column("ledger_ref", sa.String(length=300), nullable=True),
        sa.CheckConstraint("scope = 'private'"),
        sa.UniqueConstraint("scope", "namespace_id", "version_number"),
    )
    op.create_index(
        "ix_private_blackboard_lookup",
        "blackboard_versions",
        ["scope", "namespace_id", "version_number"],
    )
    op.create_index(
        "ix_private_blackboard_created_at",
        "blackboard_versions",
        ["scope", "namespace_id", "created_at"],
    )
    op.create_table(
        "central_blackboard_versions",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("scope", sa.String(length=16), nullable=False),
        sa.Column("namespace_id", sa.String(length=200), nullable=False),
        sa.Column("council_id", sa.String(length=100), nullable=True),
        sa.Column("version_number", sa.Integer(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("actor_id", sa.String(length=200), nullable=False),
        sa.Column("reason", sa.String(length=2000), nullable=False),
        sa.Column("evidence", sa.JSON(), nullable=False),
        sa.Column("changes", sa.JSON(), nullable=False),
        sa.Column("snapshot", sa.JSON(), nullable=True),
        sa.Column("ledger_ref", sa.String(length=300), nullable=True),
        sa.CheckConstraint("scope = 'central'"),
        sa.UniqueConstraint("scope", "namespace_id", "version_number"),
    )
    op.create_index(
        "ix_central_blackboard_lookup",
        "central_blackboard_versions",
        ["scope", "namespace_id", "version_number"],
    )
    op.create_index(
        "ix_central_blackboard_created_at",
        "central_blackboard_versions",
        ["scope", "namespace_id", "created_at"],
    )
    op.create_table(
        "blackboard_retention",
        sa.Column("council_id", sa.String(length=100), primary_key=True),
        sa.Column("retention_depth", sa.Integer(), nullable=False),
    )
    op.create_table(
        "blackboard_write_rejections",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("council_id", sa.String(length=100), nullable=False),
        sa.Column("actor_id", sa.String(length=200), nullable=False),
        sa.Column("rejection_code", sa.String(length=100), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    if op.get_bind().dialect.name == "postgresql":
        statements = (
            """
            DO $$
            BEGIN
              IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'sdlc_council') THEN
                CREATE ROLE sdlc_council NOLOGIN;
              END IF;
              IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'sdlc_memory_update') THEN
                CREATE ROLE sdlc_memory_update NOLOGIN;
              END IF;
            END
            $$
            """,
            "REVOKE ALL ON blackboard_versions, central_blackboard_versions, "
            "blackboard_retention, blackboard_write_rejections FROM PUBLIC",
            "GRANT SELECT, INSERT, DELETE ON blackboard_versions TO sdlc_council",
            "GRANT SELECT ON central_blackboard_versions TO sdlc_council",
            "GRANT SELECT, INSERT ON central_blackboard_versions TO sdlc_memory_update",
            "GRANT SELECT, INSERT, UPDATE ON blackboard_retention TO sdlc_council",
            "GRANT INSERT ON blackboard_write_rejections TO sdlc_memory_update",
            "GRANT USAGE, SELECT ON SEQUENCE blackboard_versions_id_seq TO sdlc_council",
            "GRANT USAGE, SELECT ON SEQUENCE central_blackboard_versions_id_seq "
            "TO sdlc_memory_update",
            "GRANT USAGE, SELECT ON SEQUENCE blackboard_write_rejections_id_seq "
            "TO sdlc_memory_update",
            "ALTER TABLE blackboard_versions ENABLE ROW LEVEL SECURITY",
            """
            CREATE POLICY blackboard_council_read ON blackboard_versions
              FOR SELECT TO sdlc_council
              USING (
                scope = 'private'
                AND namespace_id = current_setting('sdlc.council_id', true)
                AND council_id = current_setting('sdlc.council_id', true)
              )
            """,
            """
            CREATE POLICY blackboard_council_private_insert ON blackboard_versions
              FOR INSERT TO sdlc_council
              WITH CHECK (
                scope = 'private'
                AND namespace_id = current_setting('sdlc.council_id', true)
                AND council_id = current_setting('sdlc.council_id', true)
              )
            """,
            """
            CREATE POLICY blackboard_council_private_delete ON blackboard_versions
              FOR DELETE TO sdlc_council
              USING (
                scope = 'private'
                AND namespace_id = current_setting('sdlc.council_id', true)
                AND council_id = current_setting('sdlc.council_id', true)
              )
            """,
            "ALTER TABLE central_blackboard_versions ENABLE ROW LEVEL SECURITY",
            """
            CREATE POLICY central_blackboard_council_read ON central_blackboard_versions
              FOR SELECT TO sdlc_council USING (scope = 'central')
            """,
            """
            CREATE POLICY central_blackboard_update_agent_read ON central_blackboard_versions
              FOR SELECT TO sdlc_memory_update USING (true)
            """,
            """
            CREATE POLICY central_blackboard_update_agent_insert ON central_blackboard_versions
              FOR INSERT TO sdlc_memory_update
              WITH CHECK (scope = 'central' AND namespace_id = 'project')
            """,
            "ALTER TABLE blackboard_retention ENABLE ROW LEVEL SECURITY",
            """
            CREATE POLICY blackboard_retention_council ON blackboard_retention
              FOR ALL TO sdlc_council
              USING (council_id = current_setting('sdlc.council_id', true))
              WITH CHECK (council_id = current_setting('sdlc.council_id', true))
            """,
        )
        for statement in statements:
            op.execute(statement)


def downgrade() -> None:
    """Remove blackboard tables and their PostgreSQL policies."""
    if op.get_bind().dialect.name == "postgresql":
        op.execute(
            """
            DROP POLICY IF EXISTS blackboard_council_read ON blackboard_versions;
            DROP POLICY IF EXISTS blackboard_council_private_insert ON blackboard_versions;
            DROP POLICY IF EXISTS blackboard_council_private_delete ON blackboard_versions;
            DROP POLICY IF EXISTS central_blackboard_council_read ON central_blackboard_versions;
            DROP POLICY IF EXISTS central_blackboard_update_agent_read
              ON central_blackboard_versions;
            DROP POLICY IF EXISTS central_blackboard_update_agent_insert
              ON central_blackboard_versions;
            DROP POLICY IF EXISTS blackboard_retention_council ON blackboard_retention;
            """
        )
    op.drop_table("blackboard_write_rejections")
    op.drop_table("blackboard_retention")
    op.drop_index("ix_central_blackboard_created_at", table_name="central_blackboard_versions")
    op.drop_index("ix_central_blackboard_lookup", table_name="central_blackboard_versions")
    op.drop_table("central_blackboard_versions")
    op.drop_index("ix_private_blackboard_created_at", table_name="blackboard_versions")
    op.drop_index("ix_private_blackboard_lookup", table_name="blackboard_versions")
    op.drop_table("blackboard_versions")
