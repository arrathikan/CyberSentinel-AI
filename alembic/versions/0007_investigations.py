"""Store bounded investigation runs, execution events, and reports."""

import sqlalchemy as sa
from alembic import op

revision = "0007_investigations"
down_revision = "0006_drift_monitoring"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "investigations",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column(
            "incident_id", sa.Integer(), sa.ForeignKey("incidents.id"), nullable=False
        ),
        sa.Column("request_key", sa.String(36), nullable=False),
        sa.Column("status", sa.String(24), nullable=False),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("completed_at", sa.DateTime(timezone=True)),
        sa.Column("events", sa.JSON(), nullable=False),
        sa.Column("report", sa.JSON(none_as_null=True)),
        sa.Column("failure", sa.Text()),
        sa.UniqueConstraint(
            "incident_id", "request_key", name="uq_investigation_request"
        ),
        sa.CheckConstraint(
            "status IN ('running', 'completed', 'completed_with_gaps', 'failed')",
            name="ck_investigation_status",
        ),
    )
    op.create_index("ix_investigations_incident_id", "investigations", ["incident_id"])
    op.create_index(
        "uq_investigation_running",
        "investigations",
        ["incident_id"],
        unique=True,
        postgresql_where=sa.text("status = 'running'"),
    )


def downgrade():
    op.drop_table("investigations")
