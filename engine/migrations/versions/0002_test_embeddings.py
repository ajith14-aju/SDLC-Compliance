"""Add the PostgreSQL pgvector index for local test embeddings."""

from __future__ import annotations

from alembic import op

revision = "0002_test_embeddings"
down_revision = "0001_blackboards"
branch_labels = None
depends_on = None


def upgrade() -> None:
    """Create the 384-dimensional pgvector table for the configured local model."""
    if op.get_bind().dialect.name != "postgresql":
        return
    op.execute("CREATE EXTENSION IF NOT EXISTS vector")
    op.execute(
        """
        CREATE TABLE sdlc_test_embeddings (
            workspace_id varchar(200) NOT NULL,
            test_id varchar(8) NOT NULL,
            source_ref varchar(2000) NOT NULL,
            content_hash varchar(71) NOT NULL,
            model_id varchar(300) NOT NULL,
            embedding vector(384) NOT NULL,
            PRIMARY KEY (workspace_id, model_id, test_id),
            CHECK (test_id ~ '^TEST-[0-9]{3}$'),
            CHECK (content_hash ~ '^sha256:[0-9a-f]{64}$')
        )
        """
    )
    op.execute(
        "CREATE INDEX ix_sdlc_test_embeddings_model "
        "ON sdlc_test_embeddings (workspace_id, model_id)"
    )
    op.execute("REVOKE ALL ON sdlc_test_embeddings FROM PUBLIC")
    op.execute("GRANT SELECT, INSERT, UPDATE ON sdlc_test_embeddings TO sdlc_council")
    op.execute("ALTER TABLE sdlc_test_embeddings ENABLE ROW LEVEL SECURITY")
    op.execute(
        """
        CREATE POLICY test_embeddings_workspace_isolation ON sdlc_test_embeddings
        FOR ALL TO sdlc_council
        USING (workspace_id = current_setting('sdlc.workspace_id', true))
        WITH CHECK (workspace_id = current_setting('sdlc.workspace_id', true))
        """
    )


def downgrade() -> None:
    """Remove test embeddings without removing the shared pgvector extension."""
    if op.get_bind().dialect.name == "postgresql":
        op.execute(
            "DROP POLICY IF EXISTS test_embeddings_workspace_isolation ON sdlc_test_embeddings"
        )
        op.execute("DROP INDEX IF EXISTS ix_sdlc_test_embeddings_model")
        op.execute("DROP TABLE IF EXISTS sdlc_test_embeddings")
