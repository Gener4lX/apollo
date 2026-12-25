# -*- coding: utf-8 -*-
"""API endpoints for real-time clerk web presence, submission collision detection, nudges, and phone telemetry."""

from __future__ import annotations

from http import HTTPStatus
from typing import Optional

from flask import Blueprint, jsonify, request
from flask_babel import gettext as _
from flask_security import current_user, login_required
from sqlalchemy.orm import joinedload

from apollo.calls.helpers import hash_token
from apollo.calls.models import ClerkDevice, SupervisorNudge, now_naive_utc
from apollo.calls.monitoring import (
    get_pending_nudges_for_user,
    log_clerk_activity,
    record_phone_telemetry,
    record_web_heartbeat,
    refresh_pending_nudge_flag_after_ack,
)
from apollo.core import csrf, db

bp = Blueprint("calls_monitoring", __name__)


def _extract_bearer() -> Optional[str]:
    auth_header = (request.headers.get("Authorization") or "").strip()
    if auth_header.lower().startswith("bearer "):
        tok = auth_header[7:].strip()
        return tok or None
    return None


def _authenticate_active_device() -> Optional[ClerkDevice]:
    raw_token = _extract_bearer()
    if not raw_token:
        return None
    try:
        digest = hash_token(raw_token)
    except ValueError:
        return None
    device = (
        ClerkDevice.query.options(joinedload(ClerkDevice.user))
        .filter_by(api_token_hash=digest, is_active=True)
        .first()
    )
    if not device or not device.user or not device.user.active:
        return None
    return device


def _unpaired_401():
    return (
        jsonify(
            {
                "status": "error",
                "error": "DEVICE_UNPAIRED",
                "code": "DEVICE_UNPAIRED",
                "message": _("This phone has been unpaired from Apollo."),
            }
        ),
        HTTPStatus.UNAUTHORIZED,
    )


@bp.route("/api/monitoring/web-heartbeat/", methods=["POST"])
@csrf.exempt
@login_required
def web_presence_heartbeat():
    """Receive 20s browser heartbeat, update active/collision state, and return live notices + nudges."""
    user = current_user._get_current_object()
    payload = request.get_json(silent=True) or {}
    result = record_web_heartbeat(user, payload)
    return jsonify({"status": "ok", **result})


@bp.route("/api/monitoring/nudges/<int:nudge_id>/ack/", methods=["POST"])
@csrf.exempt
def acknowledge_supervisor_nudge(nudge_id: int):
    """Mark a SupervisorNudge as acknowledged from either Apollo Web or ApolloCompanionApp."""
    device = _authenticate_active_device()
    if _extract_bearer() and device is None:
        return _unpaired_401()

    if device is not None:
        user = device.user
    elif current_user and current_user.is_authenticated:
        user = current_user._get_current_object()
    else:
        return jsonify({"status": "error", "message": _("Authentication required.")}), HTTPStatus.UNAUTHORIZED

    nudge = SupervisorNudge.query.filter_by(
        id=nudge_id,
        deployment_id=user.deployment_id,
        recipient_id=user.id,
    ).first()
    if not nudge:
        return jsonify({"status": "error", "message": _("Notice not found.")}), HTTPStatus.NOT_FOUND

    if nudge.acknowledged_at is None:
        nudge.acknowledged_at = now_naive_utc()
        db.session.commit()
        refresh_pending_nudge_flag_after_ack(user.id)
        log_clerk_activity(
            user,
            action_type="NUDGE_ACKNOWLEDGED",
            summary=f"Acknowledged supervisor notice: {nudge.title}",
            details={"nudge_id": nudge.id, "channel": "ANDROID" if device else "WEB"},
        )

    return jsonify({"status": "ok", "nudge_id": nudge.id})


@bp.route("/api/devices/telemetry/", methods=["POST"])
@csrf.exempt
def report_device_telemetry():
    """Receive live call state, battery, queue & setup telemetry from ApolloCompanionApp."""
    device = _authenticate_active_device()
    if device is None:
        return _unpaired_401()

    payload = request.get_json(silent=True) or {}
    sanitized = record_phone_telemetry(device, payload)
    pending_nudges = get_pending_nudges_for_user(device.user_id, limit=3)

    return jsonify(
        {
            "status": "ok",
            "telemetry": sanitized,
            "pending_nudges": pending_nudges,
        }
    )
