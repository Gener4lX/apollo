"""Add composite index on clerk_activity_log (deployment_id, action_type, created).

Revision ID: f1c3a7e92b40
Revises: e4b81d209a7c
Create Date: 2026-12-25 18:35:00.000000

"""

from alembic import op

# revision identifiers, used by Alembic.
revision = "f1c3a7e92b40"
down_revision = "e4b81d209a7c"
branch_labels = None
depends_on = None


def upgrade():
    """Database upgrade migration."""
    op.create_index(
        "ix_clerk_activity_dep_action_created",
        "clerk_activity_log",
        ["deployment_id", "action_type", "created"],
        unique=False,
    )


def downgrade():
    """Database downgrade migration."""
    op.drop_index("ix_clerk_activity_dep_action_created", table_name="clerk_activity_log")
