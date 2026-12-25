# -*- coding: utf-8 -*-
"""Models for paired clerk Android companion devices and QR pairing tokens."""

from datetime import datetime, timezone

from sqlalchemy.dialects.postgresql import JSONB

from apollo import utils
from apollo.core import db
from apollo.dal.models import BaseModel


def to_naive_utc(dt: datetime | None) -> datetime | None:
    """Convert any aware or naive datetime to a naive UTC datetime for PostgreSQL TIMESTAMP columns."""
    if dt is None:
        return None
    if dt.tzinfo is not None:
        return dt.astimezone(timezone.utc).replace(tzinfo=None)
    return dt


def now_naive_utc() -> datetime:
    """Return current UTC timestamp as naive datetime matching PostgreSQL TIMESTAMP WITHOUT TIME ZONE."""
    return to_naive_utc(utils.current_timestamp())


class ClerkDevice(BaseModel):
    """Represents an Android companion phone paired to an Apollo clerk (User)."""

    __tablename__ = "clerk_device"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("user.id", ondelete="CASCADE"), nullable=False, index=True)
    deployment_id = db.Column(
        db.Integer, db.ForeignKey("deployment.id", ondelete="CASCADE"), nullable=False, index=True
    )
    device_name = db.Column(db.String(255), nullable=False, default="Android Device")
    device_identifier = db.Column(db.String(128), nullable=True)
    fcm_token = db.Column(db.String(512), nullable=True)
    api_token_hash = db.Column(db.String(128), nullable=False, unique=True, index=True)
    is_active = db.Column(db.Boolean, default=True, nullable=False)
    paired_at = db.Column(db.DateTime, nullable=False, default=now_naive_utc)
    last_seen_at = db.Column(db.DateTime, nullable=False, default=now_naive_utc)
    last_telemetry = db.Column(JSONB, nullable=True)

    user = db.relationship(
        "User",
        backref=db.backref("companion_devices", cascade="all, delete", passive_deletes=True),
    )
    deployment = db.relationship(
        "Deployment",
        backref=db.backref("companion_devices", cascade="all, delete", passive_deletes=True),
    )


class DevicePairingToken(BaseModel):
    """Short-lived one-time token encoded into the web UI QR code for pairing a phone."""

    __tablename__ = "device_pairing_token"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("user.id", ondelete="CASCADE"), nullable=False, index=True)
    deployment_id = db.Column(db.Integer, db.ForeignKey("deployment.id", ondelete="CASCADE"), nullable=False)
    token_hash = db.Column(db.String(128), nullable=False, unique=True, index=True)
    expires_at = db.Column(db.DateTime, nullable=False)
    used_at = db.Column(db.DateTime, nullable=True)
    created = db.Column(db.DateTime, nullable=False, default=now_naive_utc)

    user = db.relationship(
        "User",
        backref=db.backref("device_pairing_tokens", cascade="all, delete", passive_deletes=True),
    )
    deployment = db.relationship(
        "Deployment",
        backref=db.backref("device_pairing_tokens", cascade="all, delete", passive_deletes=True),
    )

    @property
    def is_valid(self) -> bool:
        expires = to_naive_utc(self.expires_at)
        return self.used_at is None and expires is not None and expires > now_naive_utc()


class ClerkActivityLog(BaseModel):
    """Durable audit log of clerk workstation & pairing actions for live SLA metrics and timelines."""

    __tablename__ = "clerk_activity_log"
    __table_args__ = (
        db.Index("ix_clerk_activity_dep_user_created", "deployment_id", "user_id", "created"),
        db.Index("ix_clerk_activity_dep_action_created", "deployment_id", "action_type", "created"),
    )

    id = db.Column(db.Integer, primary_key=True)
    deployment_id = db.Column(
        db.Integer, db.ForeignKey("deployment.id", ondelete="CASCADE"), nullable=False, index=True
    )
    user_id = db.Column(db.Integer, db.ForeignKey("user.id", ondelete="CASCADE"), nullable=False, index=True)
    submission_id = db.Column(
        db.Integer, db.ForeignKey("submission.id", ondelete="SET NULL"), nullable=True, index=True
    )
    action_type = db.Column(db.String(40), nullable=False, index=True)
    summary = db.Column(db.String(255), nullable=False, default="")
    dwell_seconds = db.Column(db.Integer, nullable=True)
    details = db.Column(JSONB, nullable=True, default=dict)
    created = db.Column(db.DateTime, nullable=False, default=now_naive_utc, index=True)

    user = db.relationship(
        "User",
        backref=db.backref("clerk_activity_logs", cascade="all, delete", passive_deletes=True),
    )
    deployment = db.relationship(
        "Deployment",
        backref=db.backref("clerk_activity_logs", cascade="all, delete", passive_deletes=True),
    )
    submission = db.relationship("Submission")


class SupervisorNudge(BaseModel):
    """Targeted or broadcast message sent by an Admin/Supervisor to a clerk on Web + Companion Phone."""

    __tablename__ = "supervisor_nudge"

    id = db.Column(db.Integer, primary_key=True)
    deployment_id = db.Column(
        db.Integer, db.ForeignKey("deployment.id", ondelete="CASCADE"), nullable=False, index=True
    )
    sender_id = db.Column(db.Integer, db.ForeignKey("user.id", ondelete="SET NULL"), nullable=True, index=True)
    recipient_id = db.Column(db.Integer, db.ForeignKey("user.id", ondelete="CASCADE"), nullable=False, index=True)
    severity = db.Column(db.String(16), nullable=False, default="WARNING")
    title = db.Column(db.String(120), nullable=False, default="Supervisor Notice")
    message = db.Column(db.Text, nullable=False)
    is_broadcast = db.Column(db.Boolean, nullable=False, default=False)
    delivered_to_phone = db.Column(db.Boolean, nullable=False, default=False)
    acknowledged_at = db.Column(db.DateTime, nullable=True)
    created = db.Column(db.DateTime, nullable=False, default=now_naive_utc, index=True)

    sender = db.relationship("User", foreign_keys=[sender_id])
    recipient = db.relationship(
        "User",
        foreign_keys=[recipient_id],
        backref=db.backref("received_nudges", cascade="all, delete", passive_deletes=True),
    )
    deployment = db.relationship(
        "Deployment",
        backref=db.backref("supervisor_nudges", cascade="all, delete", passive_deletes=True),
    )
