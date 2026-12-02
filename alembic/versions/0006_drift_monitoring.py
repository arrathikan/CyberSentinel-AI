"""Add the bounded drift sample buffer and monitoring reports."""

import sqlalchemy as sa
from alembic import op

revision = "0006_drift_monitoring"
down_revision = "0005_incident_correlation"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "drift_samples",
        sa.Column("slot", sa.Integer(), primary_key=True, autoincrement=False),
        sa.Column("prediction_id", sa.Integer(), nullable=False),
        sa.Column("model_key", sa.String(64), nullable=False),
        sa.Column("captured_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("values", sa.JSON(), nullable=False),
        sa.Column("source", sa.String(24), nullable=False),
    )
    op.create_index("ix_drift_samples_captured_at", "drift_samples", ["captured_at"])
    op.create_table(
        "drift_references",
        sa.Column("id", sa.String(64), primary_key=True),
        sa.Column("model_key", sa.String(64), nullable=False),
        sa.Column("metadata_json", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_drift_references_model_key", "drift_references", ["model_key"])
    op.create_table(
        "drift_reports",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column(
            "reference_id",
            sa.String(64),
            sa.ForeignKey("drift_references.id"),
            nullable=False,
        ),
        sa.Column("window_start", sa.DateTime(timezone=True), nullable=False),
        sa.Column("window_end", sa.DateTime(timezone=True), nullable=False),
        sa.Column("sample_count", sa.Integer(), nullable=False),
        sa.Column("source", sa.String(24), nullable=False),
        sa.Column("status", sa.String(24), nullable=False),
        sa.Column("drifted_feature_count", sa.Integer(), nullable=False),
        sa.Column("policy", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    for name in ("reference_id", "window_end", "created_at"):
        op.create_index(f"ix_drift_reports_{name}", "drift_reports", [name])
    op.create_table(
        "drift_feature_results",
        sa.Column(
            "report_id",
            sa.Integer(),
            sa.ForeignKey("drift_reports.id", ondelete="CASCADE"),
            primary_key=True,
        ),
        sa.Column("position", sa.Integer(), primary_key=True),
        sa.Column("status", sa.String(24), nullable=False),
        sa.Column("metrics", sa.JSON(), nullable=False),
    )


def downgrade():
    for table in (
        "drift_feature_results",
        "drift_reports",
        "drift_references",
        "drift_samples",
    ):
        op.drop_table(table)
