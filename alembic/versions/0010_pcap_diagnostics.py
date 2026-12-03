"""Persist bounded, pseudonymized PCAP diagnostics."""

import sqlalchemy as sa

from alembic import op

revision = "0010_pcap_diagnostics"
down_revision = "0009_prediction_input_source"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "pcap_analyses",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("request_key", sa.String(36), nullable=False, unique=True),
        sa.Column("digest", sa.String(64), nullable=False),
        sa.Column("original_filename", sa.String(120), nullable=False),
        sa.Column("capture_format", sa.String(8), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("duration_ms", sa.Integer(), nullable=False),
        sa.Column("status", sa.String(24), nullable=False),
        sa.Column("extractor_version", sa.String(24), nullable=False),
        sa.Column("compatibility", sa.JSON(), nullable=False),
        sa.Column("packet_counts", sa.JSON(), nullable=False),
        sa.Column("extracted_flows", sa.Integer(), nullable=False),
        sa.Column("incomplete_flows", sa.Integer(), nullable=False),
        sa.CheckConstraint(
            "status = 'incompatible'", name="ck_pcap_analyses_diagnostics_only"
        ),
    )
    op.create_table(
        "pcap_flows",
        sa.Column("analysis_id", sa.Integer(), primary_key=True),
        sa.Column("flow_number", sa.Integer(), primary_key=True),
        sa.Column("protocol", sa.String(3), nullable=False),
        sa.Column("diagnostics", sa.JSON(), nullable=False),
        sa.ForeignKeyConstraint(
            ["analysis_id"], ["pcap_analyses.id"], ondelete="CASCADE"
        ),
        sa.CheckConstraint("protocol IN ('tcp', 'udp')", name="ck_pcap_flow_protocol"),
    )


def downgrade():
    op.drop_table("pcap_flows")
    op.drop_table("pcap_analyses")
