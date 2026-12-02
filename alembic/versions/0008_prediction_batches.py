"""Persist completed CSV batches and their ordered prediction references."""

import sqlalchemy as sa
from alembic import op

revision = "0008_prediction_batches"
down_revision = "0007_investigations"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "prediction_batches",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("request_key", sa.String(36), nullable=False, unique=True),
        sa.Column("digest", sa.String(64), nullable=False),
        sa.Column("original_filename", sa.String(120), nullable=False),
        sa.Column("model_name", sa.String(100), nullable=False),
        sa.Column("model_version", sa.Text()),
        sa.Column("threshold", sa.Float(), nullable=False),
        sa.Column("total_rows", sa.Integer(), nullable=False),
        sa.Column("processed_rows", sa.Integer(), nullable=False),
        sa.Column("attack_count", sa.Integer(), nullable=False),
        sa.Column("failed_rows", sa.Integer(), nullable=False),
        sa.Column("status", sa.String(24), nullable=False),
        sa.Column("duration_ms", sa.Integer(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_table(
        "batch_prediction_rows",
        sa.Column(
            "batch_id",
            sa.Integer(),
            sa.ForeignKey("prediction_batches.id", ondelete="CASCADE"),
            primary_key=True,
        ),
        sa.Column("row_number", sa.Integer(), primary_key=True),
        sa.Column(
            "prediction_id",
            sa.Integer(),
            sa.ForeignKey("predictions.id"),
            nullable=False,
            unique=True,
        ),
    )


def downgrade():
    op.drop_table("batch_prediction_rows")
    op.drop_table("prediction_batches")
