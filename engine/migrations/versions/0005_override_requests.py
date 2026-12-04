"""Persist override request projections for signed lifecycle events. @req REQ-011"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0005_override_requests"
down_revision = "0004_github_webhook_inbox"
branch_labels = None
depends_on = None


def upgrade() -> None:
    """Create the durable exception lookup projection and a restricted writer role."""
    op.create_table(
        "override_requests",
        sa.Column("request_id", sa.String(length=100), primary_key=True),
        sa.Column("status", sa.String(length=16), nullable=False),
        sa.Column("request_payload", sa.JSON(), nullable=False),
        sa.Column("requested_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "status IN ('pending', 'approved', 'expired')",
            name="ck_override_request_status",
        ),
    )
    if op.get_bind().dialect.name == "postgresql":
        op.execute(
            """
            DO $$
            BEGIN
              IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'sdlc_override_writer') THEN
                CREATE ROLE sdlc_override_writer NOLOGIN;
              END IF;
            END
            $$
            """
        )
        op.execute("REVOKE ALL ON override_requests FROM PUBLIC")
        op.execute("GRANT SELECT, INSERT, UPDATE ON override_requests TO sdlc_override_writer")


def downgrade() -> None:
    """Remove the override request projection."""
    op.drop_table("override_requests")
