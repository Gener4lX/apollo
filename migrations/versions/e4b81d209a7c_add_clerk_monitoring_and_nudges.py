"""Add clerk activity log, supervisor nudges, and device telemetry snapshot.

Revision ID: e4b81d209a7c
Revises: d92f4a81c3e5
Create Date: 2026-12-25 16:45:00.000000

"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

# revision identifiers, used by Alembic.
revision = "e4b81d209a7c"
down_revision = "d92f4a81c3e5"
branch_labels = None
depends_on = None


def upgrade():
    """Database upgrade migration."""
    with op.batch_alter_table("clerk_device", schema=None) as batch_op:
        batch_op.add_column(sa.Column("last_telemetry", postgresql.JSONB(astext_type=sa.Text()), nullable=True))

    op.create_table(
        "clerk_activity_log",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("uuid", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("deployment_id", sa.Integer(), nullable=False),
        sa.Column("user_id", sa.Integer(), nullable=False),
        sa.Column("submission_id", sa.Integer(), nullable=True),
        sa.Column("action_type", sa.String(length=40), nullable=False),
        sa.Column("summary", sa.String(length=255), nullable=False),
        sa.Column("dwell_seconds", sa.Integer(), nullable=True),
        sa.Column("details", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        sa.Column("created", sa.DateTime(), nullable=False),
        sa.ForeignKeyConstraint(["deployment_id"], ["deployment.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["submission_id"], ["submission.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["user_id"], ["user.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_clerk_activity_log_deployment_id", "clerk_activity_log", ["deployment_id"], unique=False)
    op.create_index("ix_clerk_activity_log_user_id", "clerk_activity_log", ["user_id"], unique=False)
    op.create_index("ix_clerk_activity_log_submission_id", "clerk_activity_log", ["submission_id"], unique=False)
    op.create_index("ix_clerk_activity_log_action_type", "clerk_activity_log", ["action_type"], unique=False)
    op.create_index("ix_clerk_activity_log_created", "clerk_activity_log", ["created"], unique=False)
    op.create_index(
        "ix_clerk_activity_dep_user_created",
        "clerk_activity_log",
        ["deployment_id", "user_id", "created"],
        unique=False,
    )

    op.create_table(
        "supervisor_nudge",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("uuid", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("deployment_id", sa.Integer(), nullable=False),
        sa.Column("sender_id", sa.Integer(), nullable=True),
        sa.Column("recipient_id", sa.Integer(), nullable=False),
        sa.Column("severity", sa.String(length=16), nullable=False),
        sa.Column("title", sa.String(length=120), nullable=False),
        sa.Column("message", sa.Text(), nullable=False),
        sa.Column("is_broadcast", sa.Boolean(), server_default=sa.false(), nullable=False),
        sa.Column("delivered_to_phone", sa.Boolean(), server_default=sa.false(), nullable=False),
        sa.Column("acknowledged_at", sa.DateTime(), nullable=True),
        sa.Column("created", sa.DateTime(), nullable=False),
        sa.ForeignKeyConstraint(["deployment_id"], ["deployment.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["recipient_id"], ["user.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["sender_id"], ["user.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_supervisor_nudge_deployment_id", "supervisor_nudge", ["deployment_id"], unique=False)
    op.create_index("ix_supervisor_nudge_sender_id", "supervisor_nudge", ["sender_id"], unique=False)
    op.create_index("ix_supervisor_nudge_recipient_id", "supervisor_nudge", ["recipient_id"], unique=False)
    op.create_index("ix_supervisor_nudge_created", "supervisor_nudge", ["created"], unique=False)


def downgrade():
    """Database downgrade migration."""
    op.drop_index("ix_supervisor_nudge_created", table_name="supervisor_nudge")
    op.drop_index("ix_supervisor_nudge_recipient_id", table_name="supervisor_nudge")
    op.drop_index("ix_supervisor_nudge_sender_id", table_name="supervisor_nudge")
    op.drop_index("ix_supervisor_nudge_deployment_id", table_name="supervisor_nudge")
    op.drop_table("supervisor_nudge")

    op.drop_index("ix_clerk_activity_dep_user_created", table_name="clerk_activity_log")
    op.drop_index("ix_clerk_activity_log_created", table_name="clerk_activity_log")
    op.drop_index("ix_clerk_activity_log_action_type", table_name="clerk_activity_log")
    op.drop_index("ix_clerk_activity_log_submission_id", table_name="clerk_activity_log")
    op.drop_index("ix_clerk_activity_log_user_id", table_name="clerk_activity_log")
    op.drop_index("ix_clerk_activity_log_deployment_id", table_name="clerk_activity_log")
    op.drop_table("clerk_activity_log")

    with op.batch_alter_table("clerk_device", schema=None) as batch_op:
        batch_op.drop_column("last_telemetry")
