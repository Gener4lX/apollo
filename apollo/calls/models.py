# -*- coding: utf-8 -*-
"""Models for paired clerk Android companion devices and QR pairing tokens."""

from apollo import utils
from apollo.core import db
from apollo.dal.models import BaseModel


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
    paired_at = db.Column(db.DateTime, nullable=False, default=utils.current_timestamp)
    last_seen_at = db.Column(db.DateTime, nullable=False, default=utils.current_timestamp)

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
    created = db.Column(db.DateTime, nullable=False, default=utils.current_timestamp)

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
        return self.used_at is None and self.expires_at > utils.current_timestamp()
