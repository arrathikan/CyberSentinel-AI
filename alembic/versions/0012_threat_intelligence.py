"""Persist normalized threat intelligence evidence and context links."""

import sqlalchemy as sa

from alembic import op

revision = "0012_threat_intelligence"
down_revision = "0011_monitoring_sessions"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "threat_indicators",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("value", sa.String(253), nullable=False, unique=True),
        sa.Column("kind", sa.String(8), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_table(
        "threat_intel_observations",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("provider", sa.String(24), nullable=False),
        sa.Column(
            "indicator_id",
            sa.Integer(),
            sa.ForeignKey("threat_indicators.id", ondelete="CASCADE"),
        ),
        sa.Column("status", sa.String(24), nullable=False),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("observed_at", sa.DateTime(timezone=True)),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("signals", sa.JSON(), nullable=False),
    )
    op.create_index(
        "ix_threat_intel_lookup",
        "threat_intel_observations",
        ["indicator_id", "provider", "started_at"],
    )
    op.create_index(
        "ix_threat_intel_budget",
        "threat_intel_observations",
        ["provider", "started_at"],
    )
    op.create_table(
        "threat_intel_links",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column(
            "observation_id",
            sa.Integer(),
            sa.ForeignKey("threat_intel_observations.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "alert_id",
            sa.Integer(),
            sa.ForeignKey("security_alerts.id", ondelete="CASCADE"),
        ),
        sa.Column(
            "incident_id",
            sa.Integer(),
            sa.ForeignKey("incidents.id", ondelete="CASCADE"),
        ),
        sa.CheckConstraint(
            "(alert_id IS NULL) <> (incident_id IS NULL)",
            name="ck_threat_intel_one_context",
        ),
        sa.UniqueConstraint("observation_id", "alert_id", name="uq_threat_intel_alert"),
        sa.UniqueConstraint(
            "observation_id", "incident_id", name="uq_threat_intel_incident"
        ),
    )
    for name in ("observation_id", "alert_id", "incident_id"):
        op.create_index(f"ix_threat_intel_links_{name}", "threat_intel_links", [name])


def downgrade():
    op.drop_table("threat_intel_links")
    op.drop_table("threat_intel_observations")
    op.drop_table("threat_indicators")
