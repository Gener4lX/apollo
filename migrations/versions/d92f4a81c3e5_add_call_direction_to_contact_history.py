"""Add call_direction column to contact_history for incoming call tracking.

Revision ID: d92f4a81c3e5
Revises: c7a19b4e2d10
Create Date: 2026-12-25 13:36:00.000000

"""

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision = "d92f4a81c3e5"
down_revision = "c7a19b4e2d10"
branch_labels = None
depends_on = None


def upgrade():
    """Database upgrade migration."""
    with op.batch_alter_table("contact_history", schema=None) as batch_op:
        batch_op.add_column(sa.Column("call_direction", sa.String(length=32), nullable=True))
        batch_op.create_index("ix_contact_history_call_direction", ["call_direction"], unique=False)

    op.execute(
        sa.text(
            "UPDATE contact_history SET call_direction = 'OUTGOING_WEB' "
            "WHERE status IS NOT NULL AND call_direction IS NULL"
        )
    )


def downgrade():
    """Database downgrade migration."""
    with op.batch_alter_table("contact_history", schema=None) as batch_op:
        batch_op.drop_index("ix_contact_history_call_direction")
        batch_op.drop_column("call_direction")
