"""Store passive monitoring sessions and bounded diagnostic snapshots."""

import sqlalchemy as sa

from alembic import op

revision = "0011_monitoring_sessions"
down_revision = "0010_pcap_diagnostics"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "monitoring_sessions",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("owner_key", sa.String(64), nullable=False),
        sa.Column("active_slot", sa.Integer(), unique=True),
        sa.Column("interface", sa.String(32), nullable=False),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("stopped_at", sa.DateTime(timezone=True)),
        sa.Column("status", sa.String(16), nullable=False),
        sa.Column("reason", sa.String(48)),
        sa.Column("link_type", sa.String(16)),
        sa.Column("model", sa.String(100), nullable=False),
        sa.Column("model_version", sa.Text()),
        sa.Column("model_sha256", sa.String(64), nullable=False),
        sa.Column("extractor_version", sa.String(24), nullable=False),
        sa.Column("stats", sa.JSON(), nullable=False),
        sa.Column("activity", sa.JSON(), nullable=False),
    )
    op.create_index(
        "ix_monitoring_sessions_owner_key", "monitoring_sessions", ["owner_key"]
    )


def downgrade():
    op.drop_table("monitoring_sessions")
