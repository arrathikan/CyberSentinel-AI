"""Record the server-assigned source of newly submitted predictions."""

import sqlalchemy as sa
from alembic import op

revision = "0009_prediction_input_source"
down_revision = "0008_prediction_batches"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("predictions", sa.Column("input_source", sa.String(12)))
    op.create_check_constraint(
        "ck_prediction_input_source",
        "predictions",
        "input_source IN ('manual', 'csv', 'api')",
    )


def downgrade():
    op.drop_constraint("ck_prediction_input_source", "predictions", type_="check")
    op.drop_column("predictions", "input_source")
