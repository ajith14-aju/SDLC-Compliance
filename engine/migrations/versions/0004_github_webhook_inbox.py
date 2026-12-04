"""Persist GitHub webhook replay state without raw request bodies. @req REQ-031"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0004_github_webhook_inbox"
down_revision = "0003_trust_feedback"
branch_labels = None
depends_on = None


def upgrade() -> None:
    """Create the server inbox and a narrowly privileged writer role."""
    op.create_table(
        "github_webhook_deliveries",
        sa.Column("delivery_id", sa.String(length=200), primary_key=True),
        sa.Column("payload_sha256", sa.String(length=64), nullable=False),
        sa.Column("event_payload", sa.JSON(), nullable=True),
        sa.Column("status", sa.String(length=16), nullable=False),
        sa.Column("received_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("claimed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "status IN ('pending', 'processing', 'completed')",
            name="ck_github_webhook_delivery_status",
        ),
        sa.CheckConstraint("length(payload_sha256) = 64"),
    )
    if op.get_bind().dialect.name == "postgresql":
        op.execute(
            """
            DO $$
            BEGIN
              IF NOT EXISTS (
                SELECT 1 FROM pg_roles WHERE rolname = 'sdlc_github_webhook_writer'
              ) THEN
                CREATE ROLE sdlc_github_webhook_writer NOLOGIN;
              END IF;
            END
            $$
            """
        )
        op.execute("REVOKE ALL ON github_webhook_deliveries FROM PUBLIC")
        op.execute(
            "GRANT SELECT, INSERT, UPDATE ON github_webhook_deliveries "
            "TO sdlc_github_webhook_writer"
        )


def downgrade() -> None:
    """Remove webhook inbox schema."""
    op.drop_table("github_webhook_deliveries")
