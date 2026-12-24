"""Add companion clerk devices and call recording columns on contact_history.

Revision ID: c7a19b4e2d10
Revises: 087e5e5941ec
Create Date: 2026-12-24 16:40:00.000000

"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

# revision identifiers, used by Alembic.
revision = "c7a19b4e2d10"
down_revision = "087e5e5941ec"
branch_labels = None
depends_on = None


def upgrade():
    """Database upgrade migration."""
    op.create_table(
        "clerk_device",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("uuid", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("user_id", sa.Integer(), nullable=False),
        sa.Column("deployment_id", sa.Integer(), nullable=False),
        sa.Column("device_name", sa.String(length=255), nullable=False),
        sa.Column("device_identifier", sa.String(length=128), nullable=True),
        sa.Column("fcm_token", sa.String(length=512), nullable=True),
        sa.Column("api_token_hash", sa.String(length=128), nullable=False),
        sa.Column("is_active", sa.Boolean(), server_default=sa.true(), nullable=False),
        sa.Column("paired_at", sa.DateTime(), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(), nullable=False),
        sa.ForeignKeyConstraint(["deployment_id"], ["deployment.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["user_id"], ["user.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_clerk_device_api_token_hash", "clerk_device", ["api_token_hash"], unique=True)
    op.create_index("ix_clerk_device_deployment_id", "clerk_device", ["deployment_id"], unique=False)
    op.create_index("ix_clerk_device_user_id", "clerk_device", ["user_id"], unique=False)

    op.create_table(
        "device_pairing_token",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("uuid", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("user_id", sa.Integer(), nullable=False),
        sa.Column("deployment_id", sa.Integer(), nullable=False),
        sa.Column("token_hash", sa.String(length=128), nullable=False),
        sa.Column("expires_at", sa.DateTime(), nullable=False),
        sa.Column("used_at", sa.DateTime(), nullable=True),
        sa.Column("created", sa.DateTime(), nullable=False),
        sa.ForeignKeyConstraint(["deployment_id"], ["deployment.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["user_id"], ["user.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_device_pairing_token_token_hash", "device_pairing_token", ["token_hash"], unique=True)
    op.create_index("ix_device_pairing_token_user_id", "device_pairing_token", ["user_id"], unique=False)

    with op.batch_alter_table("contact_history", schema=None) as batch_op:
        batch_op.alter_column("participant_id", existing_type=sa.INTEGER(), nullable=True)
        batch_op.add_column(sa.Column("submission_id", sa.Integer(), nullable=True))
        batch_op.add_column(sa.Column("phone_number", sa.String(length=64), nullable=True))
        batch_op.add_column(sa.Column("observer_name", sa.String(length=255), nullable=True))
        batch_op.add_column(sa.Column("status", sa.String(length=32), nullable=True))
        batch_op.add_column(sa.Column("duration_seconds", sa.Integer(), nullable=True))
        batch_op.add_column(sa.Column("started_at", sa.DateTime(), nullable=True))
        batch_op.add_column(sa.Column("ended_at", sa.DateTime(), nullable=True))
        batch_op.add_column(sa.Column("audio_file_path", sa.String(length=512), nullable=True))
        batch_op.add_column(sa.Column("audio_original_filename", sa.String(length=255), nullable=True))
        batch_op.add_column(sa.Column("audio_content_type", sa.String(length=128), nullable=True))
        batch_op.add_column(sa.Column("audio_file_size", sa.Integer(), nullable=True))
        batch_op.add_column(sa.Column("fcm_message_id", sa.String(length=255), nullable=True))
        batch_op.add_column(sa.Column("updated", sa.DateTime(), nullable=True))
        batch_op.create_index("ix_contact_history_submission_id", ["submission_id"], unique=False)
        batch_op.create_index("ix_contact_history_status", ["status"], unique=False)
        batch_op.create_foreign_key(
            "contact_history_submission_id_fkey",
            "submission",
            ["submission_id"],
            ["id"],
            ondelete="SET NULL",
        )


def downgrade():
    """Database downgrade migration."""
    with op.batch_alter_table("contact_history", schema=None) as batch_op:
        batch_op.drop_constraint("contact_history_submission_id_fkey", type_="foreignkey")
        batch_op.drop_index("ix_contact_history_status")
        batch_op.drop_index("ix_contact_history_submission_id")
        batch_op.drop_column("updated")
        batch_op.drop_column("fcm_message_id")
        batch_op.drop_column("audio_file_size")
        batch_op.drop_column("audio_content_type")
        batch_op.drop_column("audio_original_filename")
        batch_op.drop_column("audio_file_path")
        batch_op.drop_column("ended_at")
        batch_op.drop_column("started_at")
        batch_op.drop_column("duration_seconds")
        batch_op.drop_column("status")
        batch_op.drop_column("observer_name")
        batch_op.drop_column("phone_number")
        batch_op.drop_column("submission_id")
        batch_op.alter_column("participant_id", existing_type=sa.INTEGER(), nullable=False)

    op.drop_index("ix_device_pairing_token_user_id", table_name="device_pairing_token")
    op.drop_index("ix_device_pairing_token_token_hash", table_name="device_pairing_token")
    op.drop_table("device_pairing_token")

    op.drop_index("ix_clerk_device_user_id", table_name="clerk_device")
    op.drop_index("ix_clerk_device_deployment_id", table_name="clerk_device")
    op.drop_index("ix_clerk_device_api_token_hash", table_name="clerk_device")
    op.drop_table("clerk_device")
