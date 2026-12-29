# -*- coding: utf-8 -*-
"""API endpoints and audio streaming routes for Apollo Companion Android App integration."""

from __future__ import annotations

import base64
import io
import json
import logging
import os
from datetime import datetime, timedelta, timezone
from http import HTTPStatus
from pathlib import Path
from typing import Optional, Tuple
from urllib.parse import urlparse
from uuid import uuid4

import boto3
import qrcode
import sqlalchemy as sa
from flask import (
    Blueprint,
    Response,
    abort,
    current_app,
    g,
    jsonify,
    request,
    stream_with_context,
    url_for,
)
from flask_babel import gettext as _
from flask_security import current_user, login_required
from flask_security.utils import verify_and_update_password
from sqlalchemy import func
from sqlalchemy.orm import joinedload
from werkzeug.utils import secure_filename

from apollo import models, utils
from apollo.calls.fcm import FCMDeliveryError, is_fcm_configured, send_call_fcm_push
from apollo.calls.helpers import (
    format_duration,
    generate_secret_token,
    hash_token,
    normalize_dial_phone,
    normalize_incoming_caller_phone,
    parse_byte_range,
    parse_iso_or_epoch_timestamp,
    trailing_phone_key,
    validate_audio_filename,
    validate_call_direction,
    validate_call_status,
)
from apollo.calls.models import ClerkDevice, DevicePairingToken, now_naive_utc, to_naive_utc
from apollo.calls.monitoring import log_clerk_activity
from apollo.core import csrf, db
from apollo.frontend import permissions, route

bp = Blueprint("calls", __name__)
logger = logging.getLogger(__name__)

STREAM_CHUNK_SIZE = 64 * 1024


def _extract_bearer_token() -> Optional[str]:
    auth_header = (request.headers.get("Authorization") or "").strip()
    if auth_header.lower().startswith("bearer "):
        token = auth_header[7:].strip()
        return token or None
    return None


def _authenticate_device() -> Optional[ClerkDevice]:
    """Authenticate an Android companion app request via Authorization: Bearer <token>."""
    raw_token = _extract_bearer_token()
    if not raw_token:
        return None
    try:
        token_digest = hash_token(raw_token)
    except ValueError:
        return None

    device = (
        ClerkDevice.query.options(joinedload(ClerkDevice.user))
        .filter_by(api_token_hash=token_digest, is_active=True)
        .first()
    )
    if not device or not device.user or not device.user.active:
        return None

    device.last_seen_at = now_naive_utc()
    db.session.commit()
    return device


def _resolve_authenticated_clerk() -> Tuple[Optional[models.User], Optional[ClerkDevice]]:
    """Return ``(user, device)`` from either Bearer device token or web session login."""
    device = _authenticate_device()
    if device is not None:
        return device.user, device

    if current_user and current_user.is_authenticated:
        return current_user._get_current_object(), None

    return None, None


def _can_download_call_audio(user: models.User) -> bool:
    """Only Admins are permitted to download recorded call audio files."""
    return bool(user and user.is_admin())


def _can_listen_call_audio(user: models.User, call: models.ContactHistory) -> bool:
    if not call.user or user.deployment_id != call.user.deployment_id:
        return False
    if user.is_admin() or user.id == call.user_id:
        return True
    if current_user and current_user.is_authenticated:
        return bool(permissions.edit_submission.can() or permissions.view_participants.can())
    return False


def query_calls_for_submission(submission: models.Submission):
    """Build an eager-loaded query returning all Call Log entries for a submission or its observer."""
    conditions = [models.ContactHistory.submission_id == submission.id]
    if submission.participant_id is not None:
        conditions.append(models.ContactHistory.participant_id == submission.participant_id)

    return (
        models.ContactHistory.query.options(
            joinedload(models.ContactHistory.user),
            joinedload(models.ContactHistory.participant),
        )
        .filter(sa.or_(*conditions))
        .order_by(
            sa.func.coalesce(models.ContactHistory.started_at, models.ContactHistory.created).desc(),
            models.ContactHistory.id.desc(),
        )
    )


def _iso_utc(dt: Optional[datetime]) -> Optional[str]:
    naive = to_naive_utc(dt)
    return f"{naive.isoformat()}Z" if naive is not None else None


def _unix_utc(dt: Optional[datetime]) -> Optional[int]:
    naive = to_naive_utc(dt)
    if naive is None:
        return None
    return int(naive.replace(tzinfo=timezone.utc).timestamp())


def serialize_device(device: ClerkDevice) -> dict:
    return {
        "id": device.id,
        "device_name": device.device_name,
        "device_identifier": device.device_identifier,
        "has_fcm_token": bool(device.fcm_token),
        "is_active": device.is_active,
        "paired_at": _iso_utc(device.paired_at),
        "last_seen_at": _iso_utc(device.last_seen_at),
    }


def serialize_clerk(user: models.User) -> dict:
    return {
        "id": user.id,
        "username": user.username or user.email,
        "email": user.email,
        "display_name": user.display_name,
    }


def serialize_call(call: models.ContactHistory, viewer: Optional[models.User] = None) -> dict:
    ts = call.effective_timestamp
    audio_url = url_for("calls.stream_call_audio", call_id=call.id) if call.has_audio else None
    download_url = (
        url_for("calls.stream_call_audio", call_id=call.id, download=1)
        if (call.has_audio and (viewer is None or _can_download_call_audio(viewer)))
        else None
    )
    return {
        "id": call.id,
        "uuid": str(call.uuid) if call.uuid else None,
        "submission_id": call.submission_id,
        "participant_id": call.participant_id,
        "clerk_name": call.clerk_display_name,
        "clerk_email": call.user.email if call.user else "",
        "call_direction": call.resolved_direction,
        "is_matched_observer": bool(call.participant_id),
        "observer_name": call.resolved_observer_name,
        "phone_number": call.resolved_phone_number,
        "status": call.status or "NOTE",
        "duration_seconds": call.duration_seconds,
        "formatted_duration": format_duration(call.duration_seconds),
        "timestamp": _iso_utc(ts),
        "timestamp_unix": _unix_utc(ts),
        "started_at": _iso_utc(call.started_at),
        "ended_at": _iso_utc(call.ended_at),
        "created": _iso_utc(call.created),
        "description": call.description or "",
        "has_audio": call.has_audio,
        "audio_url": audio_url,
        "download_url": download_url,
        "audio_content_type": call.audio_content_type,
        "audio_file_size": call.audio_file_size,
    }


def _generate_qr_data_url(payload_text: str) -> str:
    qr = qrcode.QRCode(
        version=None,
        error_correction=qrcode.constants.ERROR_CORRECT_M,
        box_size=8,
        border=3,
    )
    qr.add_data(payload_text)
    qr.make(fit=True)
    img = qr.make_image(fill_color="black", back_color="white")
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    b64 = base64.b64encode(buf.getvalue()).decode("ascii")
    return f"data:image/png;base64,{b64}"


def _is_truthy_flag(raw_value) -> bool:
    if isinstance(raw_value, bool):
        return raw_value
    if raw_value is None:
        return False
    return str(raw_value).strip().lower() in ("1", "true", "yes", "on")


def _find_conflicting_active_device(user: models.User, incoming_identifier: Optional[str]) -> Optional[ClerkDevice]:
    """Return an active paired ClerkDevice belonging to ``user`` if it is a different physical phone."""
    clean_identifier = (incoming_identifier or "").strip()[:128] or None
    active_devices = (
        ClerkDevice.query.filter_by(user_id=user.id, is_active=True)
        .order_by(ClerkDevice.paired_at.desc())
        .all()
    )
    for dev in active_devices:
        if clean_identifier and dev.device_identifier == clean_identifier:
            continue
        return dev
    return None


def _device_unpaired_401():
    """Standardized 401 JSON payload when a device token has been unpaired or revoked."""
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


def unpair_clerk_devices(
    user: models.User,
    reason: str = "web_unpair",
    target_device_id: Optional[int] = None,
) -> int:
    """Deactivate active paired phone(s) for ``user`` and push a high-priority FORCE_UNPAIR FCM message."""
    if user is None or getattr(user, "id", None) is None:
        return 0

    query = ClerkDevice.query.filter_by(user_id=user.id, is_active=True)
    if target_device_id is not None:
        query = query.filter_by(id=target_device_id)

    active_devices = query.all()
    if not active_devices:
        return 0

    tokens_to_notify = []
    for dev in active_devices:
        dev.is_active = False
        if dev.fcm_token:
            tokens_to_notify.append((dev.id, dev.fcm_token.strip()))

    db.session.commit()
    log_clerk_activity(
        user,
        action_type="DEVICE_UNPAIRED",
        summary=f"Companion phone unpaired ({reason})",
        details={"reason": reason, "count": len(active_devices)},
    )

    ts_iso = _iso_utc(now_naive_utc()) or ""
    for dev_id, fcm_tok in tokens_to_notify:
        if not fcm_tok:
            continue
        try:
            send_call_fcm_push(
                fcm_tok,
                {
                    "action": "FORCE_UNPAIR",
                    "type": "FORCE_UNPAIR",
                    "reason": reason,
                    "timestamp": ts_iso,
                },
                current_app.config,
            )
        except Exception as exc:
            logger.info("Could not deliver FORCE_UNPAIR FCM push to device %s: %s", dev_id, exc)

    return len(active_devices)


def notify_and_deactivate_device(device: ClerkDevice, replaced_by_label: str) -> None:
    """Deactivate a paired ClerkDevice and send a best-effort FCM signout notice."""
    old_fcm = (device.fcm_token or "").strip()
    device.is_active = False
    if old_fcm:
        try:
            send_call_fcm_push(
                old_fcm,
                {
                    "action": "FORCE_UNPAIR",
                    "type": "DEVICE_REPLACED",
                    "reason": "device_replaced",
                    "replaced_by": replaced_by_label,
                    "timestamp": _iso_utc(now_naive_utc()) or "",
                    "message": f"Your Apollo account was paired on {replaced_by_label}.",
                },
                current_app.config,
            )
        except Exception as exc:
            logger.info("Could not deliver DEVICE_REPLACED FCM notice to device %s: %s", device.id, exc)


def _provision_device_for_user(
    user: models.User,
    *,
    device_name: str,
    device_identifier: Optional[str],
    fcm_token: Optional[str],
) -> Tuple[ClerkDevice, str]:
    """Activate or update a ClerkDevice for ``user`` and issue a fresh opaque access token."""
    now = now_naive_utc()
    raw_access_token = generate_secret_token(48)
    token_digest = hash_token(raw_access_token)
    clean_name = (device_name or "Android Companion Phone").strip()[:255] or "Android Companion Phone"
    clean_identifier = (device_identifier or "").strip()[:128] or None
    clean_fcm = (fcm_token or "").strip()[:512] or None

    # Deactivate other active devices for this clerk and notify them via FCM
    existing_devices = ClerkDevice.query.filter_by(user_id=user.id, is_active=True).all()
    reused_device = None
    for dev in existing_devices:
        if clean_identifier and dev.device_identifier == clean_identifier:
            reused_device = dev
        else:
            if dev.fcm_token and dev.fcm_token != clean_fcm:
                notify_and_deactivate_device(dev, clean_name)
            else:
                dev.is_active = False

    if reused_device is not None:
        reused_device.device_name = clean_name
        reused_device.api_token_hash = token_digest
        if clean_fcm:
            reused_device.fcm_token = clean_fcm
        reused_device.is_active = True
        reused_device.paired_at = now
        reused_device.last_seen_at = now
        device = reused_device
    else:
        device = ClerkDevice(
            user_id=user.id,
            deployment_id=user.deployment_id,
            device_name=clean_name,
            device_identifier=clean_identifier,
            fcm_token=clean_fcm,
            api_token_hash=token_digest,
            is_active=True,
            paired_at=now,
            last_seen_at=now,
        )
        db.session.add(device)

    db.session.commit()
    log_clerk_activity(
        user,
        action_type="DEVICE_PAIRED",
        summary=f"Paired companion phone: {clean_name}",
        details={"device_id": device.id, "device_name": clean_name},
    )
    return device, raw_access_token


def _external_base_url(client_base_url: Optional[str] = None) -> str:
    candidates = [
        (client_base_url or "").strip(),
        (request.headers.get("Origin") or "").strip(),
    ]
    referer = (request.headers.get("Referer") or "").strip()
    if referer.startswith(("https://", "http://")):
        ref_parsed = urlparse(referer)
        if ref_parsed.scheme and ref_parsed.netloc:
            candidates.append(f"{ref_parsed.scheme}://{ref_parsed.netloc}")

    forwarded_host = (request.headers.get("X-Forwarded-Host") or "").split(",")[0].strip()
    forwarded_proto = (request.headers.get("X-Forwarded-Proto") or "").split(",")[0].strip().lower()
    preferred_scheme = (current_app.config.get("PREFERRED_URL_SCHEME") or "https").lower()
    if forwarded_host:
        scheme = forwarded_proto if forwarded_proto in ("http", "https") else preferred_scheme
        candidates.append(f"{scheme}://{forwarded_host}")

    candidates.append(url_for("dashboard.index", _external=True).rstrip("/"))

    root = ""
    for candidate in candidates:
        if not candidate.startswith(("https://", "http://")):
            continue
        parsed_cand = urlparse(candidate)
        cand_host = (parsed_cand.hostname or "").lower()
        if cand_host and cand_host not in ("127.0.0.1", "localhost", "::1", "0.0.0.0"):
            root = f"{parsed_cand.scheme}://{parsed_cand.netloc}"
            break
    if not root:
        root = candidates[-1]

    parsed = urlparse(root)
    host = (parsed.hostname or "").lower()
    is_local = host in ("localhost", "127.0.0.1", "::1") or host.startswith(("10.", "192.168."))

    if not is_local:
        scheme = "https" if (parsed.scheme == "https" or forwarded_proto == "https" or preferred_scheme == "https") else parsed.scheme
        # Strip internal Gunicorn container ports (5000/5001) if leaked by an upstream proxy header
        if parsed.port in (5000, 5001):
            root = f"{scheme}://{parsed.hostname}"
        else:
            netloc = parsed.netloc
            root = f"{scheme}://{netloc}"

    return root.rstrip("/")


# ---------------------------------------------------------------------------
# Device Pairing & Auth Endpoints (/api/devices/...)
# ---------------------------------------------------------------------------


@route(bp, "/api/devices/status", strict_slashes=False, methods=["GET"])
def device_status():
    """Return active companion phone pairing status for the logged-in clerk or Bearer device."""
    if _extract_bearer_token():
        device = _authenticate_device()
        if device is None:
            return _device_unpaired_401()
        user = device.user
    else:
        user, device = _resolve_authenticated_clerk()
        if user is None:
            return jsonify({"status": "error", "message": _("Authentication required.")}), HTTPStatus.UNAUTHORIZED

    if device is None:
        device = (
            ClerkDevice.query.filter_by(user_id=user.id, is_active=True)
            .order_by(ClerkDevice.paired_at.desc())
            .first()
        )

    return jsonify(
        {
            "status": "ok",
            "paired": device is not None,
            "fcm_configured": is_fcm_configured(current_app.config),
            "clerk": serialize_clerk(user),
            "device": serialize_device(device) if device else None,
        }
    )


@route(bp, "/api/devices/pairing-token", strict_slashes=False, methods=["POST"])
@login_required
def create_device_pairing_token():
    """Create a short-lived QR pairing token and PNG QR image for the logged-in web clerk."""
    payload = request.get_json(silent=True) or {}
    user = current_user._get_current_object()
    now = now_naive_utc()
    ttl_seconds = int(current_app.config.get("PAIRING_TOKEN_TTL_SECONDS", 900))
    expires_at = now + timedelta(seconds=ttl_seconds)

    raw_pairing_token = generate_secret_token(32)
    pairing_row = DevicePairingToken(
        user_id=user.id,
        deployment_id=user.deployment_id,
        token_hash=hash_token(raw_pairing_token),
        expires_at=expires_at,
        created=now,
    )
    db.session.add(pairing_row)
    db.session.commit()

    base_url = _external_base_url(payload.get("client_base_url"))
    qr_payload_dict = {
        "base_url": base_url,
        "pairing_token": raw_pairing_token,
        "clerk_name": user.display_name,
        "clerk_email": user.email,
    }
    qr_payload_str = json.dumps(qr_payload_dict, separators=(",", ":"))
    qr_data_url = _generate_qr_data_url(qr_payload_str)

    return jsonify(
        {
            "status": "ok",
            "base_url": base_url,
            "pairing_token": raw_pairing_token,
            "expires_at": _iso_utc(expires_at),
            "ttl_seconds": ttl_seconds,
            "qr_payload": qr_payload_dict,
            "qr_image_data_url": qr_data_url,
        }
    )


@route(bp, "/api/devices/pair", strict_slashes=False, methods=["POST"])
@csrf.exempt
def pair_device():
    """Exchange a one-time QR pairing token from the Android app for a device access token."""
    try:
        payload = request.get_json(silent=True) or {}
        raw_pairing_token = (payload.get("pairing_token") or "").strip()
        if not raw_pairing_token:
            return jsonify({"status": "error", "message": _("pairing_token is required.")}), HTTPStatus.BAD_REQUEST

        pairing_row = (
            DevicePairingToken.query.options(joinedload(DevicePairingToken.user))
            .filter_by(token_hash=hash_token(raw_pairing_token))
            .first()
        )
        if not pairing_row or not pairing_row.is_valid or not pairing_row.user or not pairing_row.user.active:
            return (
                jsonify(
                    {
                        "status": "error",
                        "message": _("Invalid or expired pairing QR code. Please generate a new one."),
                    }
                ),
                HTTPStatus.UNAUTHORIZED,
            )

        replace_existing = _is_truthy_flag(payload.get("replace_existing"))
        conflicting = _find_conflicting_active_device(pairing_row.user, payload.get("device_identifier"))
        if conflicting is not None and not replace_existing:
            # Keep pairing_row.used_at = None so confirming replacement immediately succeeds
            return (
                jsonify(
                    {
                        "status": "conflict",
                        "code": "ALREADY_PAIRED_OTHER_DEVICE",
                        "existing_device": serialize_device(conflicting),
                        "message": _(
                            "This account is already paired to %(device)s. Confirm replacement to switch active calling to this phone.",
                            device=conflicting.device_name,
                        ),
                    }
                ),
                HTTPStatus.CONFLICT,
            )

        pairing_row.used_at = now_naive_utc()
        device, access_token = _provision_device_for_user(
            pairing_row.user,
            device_name=payload.get("device_name") or "Android Companion Phone",
            device_identifier=payload.get("device_identifier"),
            fcm_token=payload.get("fcm_token"),
        )

        return jsonify(
            {
                "status": "ok",
                "access_token": access_token,
                "base_url": _external_base_url(),
                "clerk": serialize_clerk(pairing_row.user),
                "device": serialize_device(device),
            }
        )
    except Exception as exc:
        logger.exception("Unexpected error during device QR pairing")
        db.session.rollback()
        return (
            jsonify({"status": "error", "message": f"Server error while pairing device: {exc}"}),
            HTTPStatus.INTERNAL_SERVER_ERROR,
        )


@route(bp, "/api/devices/login", strict_slashes=False, methods=["POST"])
@csrf.exempt
def login_device():
    """Fallback username/email + password login endpoint for the Android companion app."""
    try:
        payload = request.get_json(silent=True) or {}
        identifier = (payload.get("username") or payload.get("email") or "").strip()
        password = payload.get("password") or ""

        if not identifier or not password:
            return (
                jsonify({"status": "error", "message": _("Username/email and password are required.")}),
                HTTPStatus.BAD_REQUEST,
            )

        deployment = getattr(g, "deployment", None)
        query = models.User.query.filter(
            models.User.active.is_(True),
            sa.or_(
                func.lower(models.User.username) == identifier.lower(),
                func.lower(models.User.email) == identifier.lower(),
            ),
        )
        if deployment is not None:
            deployment_user = query.filter(models.User.deployment_id == deployment.id).first()
            user = deployment_user or query.first()
        else:
            user = query.first()

        if not user or not user.password or not verify_and_update_password(password, user):
            return (
                jsonify({"status": "error", "message": _("Invalid username or password.")}),
                HTTPStatus.UNAUTHORIZED,
            )

        replace_existing = _is_truthy_flag(payload.get("replace_existing"))
        conflicting = _find_conflicting_active_device(user, payload.get("device_identifier"))
        if conflicting is not None and not replace_existing:
            return (
                jsonify(
                    {
                        "status": "conflict",
                        "code": "ALREADY_PAIRED_OTHER_DEVICE",
                        "existing_device": serialize_device(conflicting),
                        "message": _(
                            "This account is already paired to %(device)s. Confirm replacement to switch active calling to this phone.",
                            device=conflicting.device_name,
                        ),
                    }
                ),
                HTTPStatus.CONFLICT,
            )

        device, access_token = _provision_device_for_user(
            user,
            device_name=payload.get("device_name") or "Android Companion Phone",
            device_identifier=payload.get("device_identifier"),
            fcm_token=payload.get("fcm_token"),
        )

        return jsonify(
            {
                "status": "ok",
                "access_token": access_token,
                "base_url": _external_base_url(),
                "clerk": serialize_clerk(user),
                "device": serialize_device(device),
            }
        )
    except Exception as exc:
        logger.exception("Unexpected error during companion app login")
        db.session.rollback()
        return (
            jsonify({"status": "error", "message": f"Server error while signing in: {exc}"}),
            HTTPStatus.INTERNAL_SERVER_ERROR,
        )


@route(bp, "/api/devices/fcm-token", strict_slashes=False, methods=["POST", "PUT"])
@csrf.exempt
def update_device_fcm_token():
    """Update the active FCM registration token for the authenticated Android device."""
    device = _authenticate_device()
    if device is None:
        return _device_unpaired_401()

    payload = request.get_json(silent=True) or {}
    fcm_token = (payload.get("fcm_token") or "").strip()
    if not fcm_token:
        return jsonify({"status": "error", "message": _("fcm_token is required.")}), HTTPStatus.BAD_REQUEST

    device.fcm_token = fcm_token[:512]
    if payload.get("device_name"):
        device.device_name = str(payload["device_name"]).strip()[:255] or device.device_name
    device.last_seen_at = now_naive_utc()
    db.session.commit()

    return jsonify({"status": "ok", "device": serialize_device(device)})


@route(bp, "/api/devices/unpair", strict_slashes=False, methods=["POST"])
@csrf.exempt
def unpair_device():
    """Unpair the active companion Android device (callable from web session or Android app)."""
    device = _authenticate_device()
    if device is not None:
        device.is_active = False
        db.session.commit()
        return jsonify({"status": "ok", "paired": False})

    if current_user and current_user.is_authenticated:
        # Enforce CSRF check when called via browser session cookie
        csrf.protect()
        user = current_user._get_current_object()
        unpair_clerk_devices(user, reason="web_unpair")
        return jsonify({"status": "ok", "paired": False})

    return jsonify({"status": "error", "message": _("Authentication required.")}), HTTPStatus.UNAUTHORIZED


# ---------------------------------------------------------------------------
# Click-to-Call Initiation, Completion, Pending Queue & Audio Streaming
# ---------------------------------------------------------------------------


@route(bp, "/api/calls/initiate", strict_slashes=False, methods=["POST"])
@login_required
def initiate_call():
    """Initiate a click-to-call session from Apollo web UI and push FCM data trigger to clerk's phone."""
    if not (permissions.edit_submission.can() or permissions.view_participants.can() or current_user.is_admin()):
        abort(HTTPStatus.FORBIDDEN)

    user = current_user._get_current_object()
    payload = request.get_json(silent=True)
    if payload is None:
        payload = request.form.to_dict()

    raw_submission_id = payload.get("submission_id")
    raw_participant_id = payload.get("participant_id")
    raw_phone = payload.get("phone_number")
    note = (payload.get("note") or "").strip() or None

    submission = None
    participant = None

    if raw_submission_id not in (None, ""):
        try:
            sub_id = int(raw_submission_id)
        except (TypeError, ValueError):
            return jsonify({"status": "error", "message": _("Invalid submission_id.")}), HTTPStatus.BAD_REQUEST

        submission = models.Submission.query.filter_by(id=sub_id, deployment_id=user.deployment_id).first()
        if submission is None:
            return jsonify({"status": "error", "message": _("Submission not found.")}), HTTPStatus.NOT_FOUND
        participant = submission.participant

    if raw_participant_id not in (None, ""):
        try:
            part_id = int(raw_participant_id)
        except (TypeError, ValueError):
            return jsonify({"status": "error", "message": _("Invalid participant_id.")}), HTTPStatus.BAD_REQUEST

        explicit_participant = (
            models.Participant.query.join(models.ParticipantSet)
            .filter(
                models.Participant.id == part_id,
                models.ParticipantSet.deployment_id == user.deployment_id,
            )
            .first()
        )
        if explicit_participant is None:
            return jsonify({"status": "error", "message": _("Participant not found.")}), HTTPStatus.NOT_FOUND
        participant = explicit_participant

    if submission is None and participant is None:
        return (
            jsonify({"status": "error", "message": _("Either submission_id or participant_id is required.")}),
            HTTPStatus.BAD_REQUEST,
        )

    candidate_phone = raw_phone
    if not candidate_phone and participant and participant.primary_phone:
        candidate_phone = participant.primary_phone
    if not candidate_phone and submission and submission.last_phone_number:
        candidate_phone = submission.last_phone_number
    if not candidate_phone and participant and participant.phones:
        candidate_phone = participant.phones[0].number

    try:
        dial_phone = normalize_dial_phone(candidate_phone)
    except ValueError as exc:
        return (
            jsonify({"status": "error", "message": _("No valid observer phone number available (%(err)s).", err=str(exc))}),
            HTTPStatus.BAD_REQUEST,
        )

    device = (
        ClerkDevice.query.filter_by(user_id=user.id, is_active=True)
        .order_by(ClerkDevice.paired_at.desc())
        .first()
    )
    if device is None:
        return (
            jsonify(
                {
                    "status": "error",
                    "code": "NO_PAIRED_DEVICE",
                    "message": _("No paired Android phone found. Please click 'Pair Phone' to connect your device."),
                }
            ),
            HTTPStatus.CONFLICT,
        )

    if participant:
        p_name = (participant.name or "").strip()
        p_code = (participant.participant_id or "").strip()
        observer_name = f"{p_name} ({p_code})" if (p_name and p_code) else (p_name or p_code or "Observer")
    elif submission and submission.location:
        observer_name = submission.location.name or "Observer"
    else:
        observer_name = "Observer"

    now = now_naive_utc()
    call_record = models.ContactHistory(
        participant_id=participant.id if participant else None,
        submission_id=submission.id if submission else None,
        user_id=user.id,
        call_direction="OUTGOING_WEB",
        phone_number=dial_phone,
        observer_name=observer_name,
        status="INITIATED",
        description=note,
        created=now,
        started_at=now,
    )
    db.session.add(call_record)
    db.session.commit()

    fcm_data = {
        "type": "CLICK_TO_CALL",
        "call_id": str(call_record.id),
        "phone_number": dial_phone,
        "observer_name": observer_name,
        "submission_id": str(submission.id) if submission else "",
    }

    if not device.fcm_token:
        warning_msg = _(
            "Your paired phone has not registered an FCM push token yet. Open Apollo Companion on your phone to sync."
        )
        return jsonify(
            {
                "status": "ok",
                "fcm_sent": False,
                "warning": warning_msg,
                "call": serialize_call(call_record, viewer=user),
            }
        )

    try:
        fcm_result = send_call_fcm_push(device.fcm_token, fcm_data, current_app.config)
    except FCMDeliveryError as exc:
        logger.warning("FCM click-to-call push failed for call_id=%s: %s", call_record.id, exc.message)
        call_record.status = "FAILED"
        failure_note = f"FCM delivery error: {exc.message}"
        call_record.description = f"{call_record.description}\n{failure_note}".strip() if call_record.description else failure_note
        if exc.unregistered:
            device.fcm_token = None
        db.session.commit()
        return (
            jsonify(
                {
                    "status": "error",
                    "code": "FCM_FAILED",
                    "message": exc.message,
                    "call": serialize_call(call_record, viewer=user),
                }
            ),
            exc.status_code,
        )

    if fcm_result.get("message_id"):
        call_record.fcm_message_id = fcm_result["message_id"]
        db.session.commit()

    return jsonify(
        {
            "status": "ok",
            "fcm_sent": bool(fcm_result.get("sent")),
            "warning": fcm_result.get("warning"),
            "call": serialize_call(call_record, viewer=user),
        }
    )


@route(bp, "/api/calls/pending", strict_slashes=False, methods=["GET"])
@csrf.exempt
def get_pending_calls():
    """Return recently initiated unclaimed calls (within last 2 minutes) for the paired clerk device."""
    device = _authenticate_device()
    if device is None:
        return _device_unpaired_401()

    cutoff = now_naive_utc() - timedelta(seconds=120)
    pending_calls = (
        models.ContactHistory.query.filter(
            models.ContactHistory.user_id == device.user_id,
            models.ContactHistory.status == "INITIATED",
            models.ContactHistory.created >= cutoff,
            sa.or_(
                models.ContactHistory.fcm_message_id.is_(None),
                ~models.ContactHistory.fcm_message_id.like("%claimed%"),
            ),
        )
        .order_by(models.ContactHistory.created.desc())
        .limit(5)
        .all()
    )

    return jsonify(
        {
            "status": "ok",
            "calls": [
                {
                    "call_id": str(c.id),
                    "phone_number": c.resolved_phone_number,
                    "observer_name": c.resolved_observer_name,
                    "submission_id": str(c.submission_id) if c.submission_id else "",
                    "initiated_at": _iso_utc(c.created),
                }
                for c in pending_calls
            ],
        }
    )


@route(bp, "/api/calls/<int:call_id>/claim", strict_slashes=False, methods=["POST"])
@csrf.exempt
def claim_call(call_id: int):
    """Acknowledge that the Android phone received the call trigger and is dialing."""
    device = _authenticate_device()
    if device is None:
        return _device_unpaired_401()

    call_record = models.ContactHistory.query.filter_by(id=call_id).first()
    if call_record is None:
        return jsonify({"status": "error", "message": _("Call record not found.")}), HTTPStatus.NOT_FOUND

    if call_record.user_id != device.user_id and not device.user.is_admin():
        return jsonify({"status": "error", "message": _("Forbidden.")}), HTTPStatus.FORBIDDEN

    existing_marker = call_record.fcm_message_id or ""
    if "claimed" not in existing_marker:
        call_record.fcm_message_id = f"{existing_marker}|claimed:{device.id}".lstrip("|")[:255]
        call_record.updated = now_naive_utc()
        db.session.commit()

    return jsonify({"status": "ok", "call_id": str(call_record.id)})


def _save_uploaded_call_recording(call_record: models.ContactHistory, file_storage) -> Tuple[str, str, str, int]:
    """Validate and persist an uploaded call audio file locally or to S3."""
    original_filename = secure_filename(file_storage.filename or "") or f"call_{call_record.id}.m4a"
    ext, canonical_mime = validate_audio_filename(original_filename, file_storage.mimetype)

    now = utils.current_timestamp()
    generated_name = f"call_{call_record.id}_{uuid4().hex[:12]}{ext}"
    rel_dir = Path(f"{now.year:04d}", f"{now.month:02d}")
    rel_path_posix = (rel_dir / generated_name).as_posix()

    if current_app.config.get("ATTACHMENTS_USE_S3"):
        bucket = current_app.config.get("AWS_DEFAULT_BUCKET")
        if not bucket:
            raise RuntimeError("ATTACHMENTS_USE_S3 is enabled but AWS_DEFAULT_BUCKET is not set")
        s3_key = f"call_recordings/{rel_path_posix}"
        data_bytes = file_storage.read()
        file_size = len(data_bytes)
        if file_size == 0:
            raise ValueError("Uploaded audio file is empty")
        s3_client = boto3.client(
            "s3",
            aws_access_key_id=current_app.config.get("AWS_ACCESS_KEY_ID"),
            aws_secret_access_key=current_app.config.get("AWS_SECRET_ACCESS_KEY"),
            region_name=current_app.config.get("AWS_DEFAULT_REGION"),
            endpoint_url=current_app.config.get("AWS_ENDPOINT_URL") or None,
        )
        s3_client.put_object(
            Bucket=bucket,
            Key=s3_key,
            Body=data_bytes,
            ContentType=canonical_mime,
        )
        return f"s3://{bucket}/{s3_key}", original_filename, canonical_mime, file_size

    base_dir = Path(current_app.config["CALL_RECORDINGS_UPLOAD_PATH"])
    target_dir = base_dir / rel_dir
    target_dir.mkdir(parents=True, exist_ok=True)
    target_file = target_dir / generated_name

    # Delete previous recording on idempotent retry if one existed locally
    if call_record.audio_file_path and not call_record.audio_file_path.startswith("s3://"):
        try:
            old_path = (base_dir / call_record.audio_file_path).resolve()
            if old_path.is_file() and str(old_path).startswith(str(base_dir.resolve())):
                old_path.unlink()
        except OSError:
            pass

    file_storage.save(str(target_file))
    file_size = target_file.stat().st_size
    if file_size == 0:
        target_file.unlink(missing_ok=True)
        raise ValueError("Uploaded audio file is empty")

    return rel_path_posix, original_filename, canonical_mime, file_size


@route(bp, "/api/calls/<int:call_id>/complete", strict_slashes=False, methods=["POST"])
@csrf.exempt
def complete_call(call_id: int):
    """Receive call duration, status, timestamps, and optional native audio recording from Android."""
    device = _authenticate_device()
    if device is None:
        return _device_unpaired_401()

    call_record = (
        models.ContactHistory.query.options(
            joinedload(models.ContactHistory.user),
            joinedload(models.ContactHistory.participant),
        )
        .filter_by(id=call_id)
        .first()
    )
    if call_record is None:
        return jsonify({"status": "error", "message": _("Call record not found.")}), HTTPStatus.NOT_FOUND

    if call_record.user_id != device.user_id and not device.user.is_admin():
        return (
            jsonify({"status": "error", "message": _("You do not have permission to update this call.")}),
            HTTPStatus.FORBIDDEN,
        )

    form_data = request.form if request.form else (request.get_json(silent=True) or {})

    try:
        call_status = validate_call_status(form_data.get("call_status") or "COMPLETED")
    except ValueError as exc:
        return jsonify({"status": "error", "message": str(exc)}), HTTPStatus.BAD_REQUEST

    raw_duration = form_data.get("duration_seconds")
    duration_seconds = 0
    if raw_duration not in (None, ""):
        try:
            duration_seconds = max(0, int(float(raw_duration)))
        except (TypeError, ValueError):
            return jsonify({"status": "error", "message": _("Invalid duration_seconds.")}), HTTPStatus.BAD_REQUEST

    try:
        started_at = parse_iso_or_epoch_timestamp(form_data.get("started_at"))
        ended_at = parse_iso_or_epoch_timestamp(form_data.get("ended_at"))
    except ValueError as exc:
        return jsonify({"status": "error", "message": f"Invalid timestamp format: {exc}"}), HTTPStatus.BAD_REQUEST

    raw_submission_id = form_data.get("submission_id")
    if call_record.submission_id is None and raw_submission_id not in (None, ""):
        try:
            sub_id = int(raw_submission_id)
            sub = models.Submission.query.filter_by(id=sub_id, deployment_id=device.deployment_id).first()
            if sub:
                call_record.submission_id = sub.id
                if call_record.participant_id is None and sub.participant_id is not None:
                    call_record.participant_id = sub.participant_id
        except (TypeError, ValueError):
            pass

    note = (form_data.get("note") or form_data.get("description") or "").strip()
    if note:
        call_record.description = note

    uploaded_audio = (
        request.files.get("audio_file")
        or request.files.get("audio")
        or request.files.get("recording")
    )
    if uploaded_audio and uploaded_audio.filename:
        try:
            stored_path, orig_name, content_type, file_size = _save_uploaded_call_recording(
                call_record, uploaded_audio
            )
        except ValueError as exc:
            return jsonify({"status": "error", "message": str(exc)}), HTTPStatus.BAD_REQUEST
        except Exception as exc:
            logger.exception("Failed saving call recording for call_id=%s", call_id)
            return (
                jsonify({"status": "error", "message": f"Failed to store audio recording: {exc}"}),
                HTTPStatus.INTERNAL_SERVER_ERROR,
            )

        call_record.audio_file_path = stored_path
        call_record.audio_original_filename = orig_name
        call_record.audio_content_type = content_type
        call_record.audio_file_size = file_size

    call_record.status = call_status
    call_record.duration_seconds = duration_seconds
    if started_at is not None:
        call_record.started_at = started_at
    if ended_at is not None:
        call_record.ended_at = ended_at
    call_record.updated = now_naive_utc()

    db.session.commit()

    return jsonify(
        {
            "status": "ok",
            "call": serialize_call(call_record, viewer=device.user),
        }
    )


def _match_observer_and_submission_by_phone(
    deployment_id: int,
    caller_phone: str,
) -> Tuple[Optional[models.Participant], Optional[models.Submission]]:
    """Match an incoming caller's Ethiopian phone number (trailing 9 digits) to an Observer and active Submission."""
    match_key = trailing_phone_key(caller_phone, 9)
    if len(match_key) != 9:
        return None, None

    digits_expr = func.regexp_replace(models.PhoneContact.number, r"[^0-9]", "", "g")

    participant = None
    try:
        default_ev = models.Event.default()
        if default_ev and default_ev.deployment_id == deployment_id:
            active_events = models.Event.overlapping_events(default_ev)
            participant = (
                active_events.join(
                    models.Participant,
                    models.Participant.participant_set_id == models.Event.participant_set_id,
                )
                .join(models.PhoneContact, models.PhoneContact.participant_id == models.Participant.id)
                .with_entities(models.Participant)
                .filter(func.right(digits_expr, 9) == match_key)
                .order_by(
                    models.PhoneContact.verified.desc(),
                    models.PhoneContact.updated.desc(),
                    models.Participant.id.desc(),
                )
                .first()
            )
    except Exception:
        participant = None

    if participant is None:
        participant = (
            models.Participant.query.join(
                models.ParticipantSet,
                models.Participant.participant_set_id == models.ParticipantSet.id,
            )
            .join(models.PhoneContact, models.PhoneContact.participant_id == models.Participant.id)
            .filter(
                models.ParticipantSet.deployment_id == deployment_id,
                func.right(digits_expr, 9) == match_key,
            )
            .order_by(
                models.PhoneContact.verified.desc(),
                models.PhoneContact.updated.desc(),
                models.Participant.id.desc(),
            )
            .first()
        )

    matched_submission = None
    if participant is None:
        sub_digits = func.regexp_replace(models.Submission.last_phone_number, r"[^0-9]", "", "g")
        matched_submission = (
            models.Submission.query.filter(
                models.Submission.deployment_id == deployment_id,
                models.Submission.submission_type == "O",
                models.Submission.last_phone_number.isnot(None),
                func.right(sub_digits, 9) == match_key,
            )
            .order_by(
                models.Submission.participant_updated.desc().nullslast(),
                models.Submission.id.desc(),
            )
            .first()
        )
        if matched_submission is not None:
            participant = matched_submission.participant

    if participant is not None and matched_submission is None:
        matched_submission = (
            models.Submission.query.join(models.Form, models.Submission.form_id == models.Form.id)
            .filter(
                models.Submission.deployment_id == deployment_id,
                models.Submission.participant_id == participant.id,
                models.Submission.submission_type == "O",
            )
            .order_by(
                sa.case((models.Form.form_type == "CHECKLIST", 0), else_=1),
                models.Submission.participant_updated.desc().nullslast(),
                models.Submission.updated.desc().nullslast(),
                models.Submission.id.desc(),
            )
            .first()
        )

    return participant, matched_submission


@route(bp, "/api/calls/sync", strict_slashes=False, methods=["POST"])
@csrf.exempt
def sync_incoming_call():
    """Persist an incoming or direct-phone outgoing call and optional recording under the paired clerk account."""
    device = _authenticate_device()
    if device is None:
        return _device_unpaired_401()

    clerk = device.user
    form_data = request.form if request.form else (request.get_json(silent=True) or {})

    caller_phone = normalize_incoming_caller_phone(form_data.get("phone_number"))
    try:
        call_direction = validate_call_direction(form_data.get("call_direction"), default="INCOMING")
    except ValueError as exc:
        return jsonify({"status": "error", "message": str(exc)}), HTTPStatus.BAD_REQUEST

    raw_duration = form_data.get("duration_seconds")
    duration_seconds = 0
    if raw_duration not in (None, ""):
        try:
            duration_seconds = max(0, int(float(raw_duration)))
        except (TypeError, ValueError):
            return jsonify({"status": "error", "message": _("Invalid duration_seconds.")}), HTTPStatus.BAD_REQUEST

    if duration_seconds > 0:
        default_status = "COMPLETED"
    elif call_direction == "OUTGOING_DIRECT":
        default_status = "NO_ANSWER"
    else:
        default_status = "MISSED"
    try:
        call_status = validate_call_status(form_data.get("call_status") or default_status)
    except ValueError as exc:
        return jsonify({"status": "error", "message": str(exc)}), HTTPStatus.BAD_REQUEST

    try:
        started_at = to_naive_utc(parse_iso_or_epoch_timestamp(form_data.get("started_at"))) or now_naive_utc()
        ended_at = to_naive_utc(parse_iso_or_epoch_timestamp(form_data.get("ended_at")))
    except ValueError as exc:
        return jsonify({"status": "error", "message": f"Invalid timestamp format: {exc}"}), HTTPStatus.BAD_REQUEST

    client_call_key = (form_data.get("client_call_key") or "").strip()[:180]
    sync_marker = f"sync:{client_call_key}" if client_call_key else None

    # 1. Deduplicate on client_call_key or (clerk.id, call_direction, phone_number/trailing-9, started_at +- 4s)
    existing_call = None
    if sync_marker:
        existing_call = models.ContactHistory.query.filter_by(
            user_id=clerk.id,
            fcm_message_id=sync_marker,
        ).first()

    if existing_call is None:
        window_seconds = 15 if call_direction == "OUTGOING_DIRECT" else 4
        window_start = started_at - timedelta(seconds=window_seconds)
        window_end = started_at + timedelta(seconds=window_seconds)
        matching_directions = (
            ("OUTGOING_DIRECT", "OUTGOING_WEB")
            if call_direction == "OUTGOING_DIRECT"
            else (call_direction,)
        )
        candidates = (
            models.ContactHistory.query.filter(
                models.ContactHistory.user_id == clerk.id,
                models.ContactHistory.call_direction.in_(matching_directions),
                sa.func.coalesce(models.ContactHistory.started_at, models.ContactHistory.created) >= window_start,
                sa.func.coalesce(models.ContactHistory.started_at, models.ContactHistory.created) <= window_end,
            )
            .all()
        )
        caller_key = trailing_phone_key(caller_phone, 9)
        for cand in candidates:
            cand_key = trailing_phone_key(cand.phone_number, 9)
            if (caller_key and cand_key == caller_key) or (cand.phone_number == caller_phone):
                existing_call = cand
                break

    # 2. Match Ethiopian observer phone number (+2519..., 09..., +2517..., 07...) if possible
    participant, matched_submission = _match_observer_and_submission_by_phone(
        deployment_id=clerk.deployment_id,
        caller_phone=caller_phone,
    )

    observer_label = None
    if participant is not None:
        p_name = (participant.name or "").strip()
        p_code = (participant.participant_id or "").strip()
        observer_label = f"{p_name} ({p_code})" if (p_name and p_code) else (p_name or p_code or None)

    now = now_naive_utc()
    if existing_call is not None:
        call_record = existing_call
        call_record.status = call_status
        call_record.duration_seconds = duration_seconds
        call_record.started_at = started_at
        if ended_at is not None:
            call_record.ended_at = ended_at
        if call_record.participant_id is None and participant is not None:
            call_record.participant_id = participant.id
        if call_record.submission_id is None and matched_submission is not None:
            call_record.submission_id = matched_submission.id
        if not call_record.observer_name and observer_label:
            call_record.observer_name = observer_label
        if sync_marker and not call_record.fcm_message_id:
            call_record.fcm_message_id = sync_marker
        call_record.updated = now
    else:
        call_record = models.ContactHistory(
            participant_id=participant.id if participant else None,
            submission_id=matched_submission.id if matched_submission else None,
            user_id=clerk.id,
            call_direction=call_direction,
            phone_number=caller_phone,
            observer_name=observer_label,
            status=call_status,
            duration_seconds=duration_seconds,
            started_at=started_at,
            ended_at=ended_at,
            fcm_message_id=sync_marker,
            description=(form_data.get("note") or "").strip() or None,
            created=now,
            updated=now,
        )
        db.session.add(call_record)
        db.session.flush()

    uploaded_audio = (
        request.files.get("audio_file")
        or request.files.get("audio")
        or request.files.get("recording")
    )
    if uploaded_audio and uploaded_audio.filename:
        try:
            stored_path, orig_name, content_type, file_size = _save_uploaded_call_recording(
                call_record, uploaded_audio
            )
        except ValueError as exc:
            db.session.rollback()
            return jsonify({"status": "error", "message": str(exc)}), HTTPStatus.BAD_REQUEST
        except Exception as exc:
            logger.exception("Failed saving incoming call recording for clerk_id=%s", clerk.id)
            db.session.rollback()
            return (
                jsonify({"status": "error", "message": f"Failed to store audio recording: {exc}"}),
                HTTPStatus.INTERNAL_SERVER_ERROR,
            )

        call_record.audio_file_path = stored_path
        call_record.audio_original_filename = orig_name
        call_record.audio_content_type = content_type
        call_record.audio_file_size = file_size

    db.session.commit()
    log_clerk_activity(
        clerk,
        action_type="CALL_SYNCED",
        submission_id=call_record.submission_id,
        summary=f"Synced {call_direction.lower()} call ({caller_phone}, {duration_seconds}s)",
        details={
            "call_id": call_record.id,
            "participant_id": call_record.participant_id,
            "direction": call_record.call_direction,
            "status": call_record.status,
            "duration_seconds": duration_seconds,
            "has_audio": call_record.has_audio,
        },
    )

    return jsonify(
        {
            "status": "ok",
            "matched_observer": participant is not None,
            "call": serialize_call(call_record, viewer=clerk),
        }
    )


@route(bp, "/api/submissions/<int:submission_id>/calls", strict_slashes=False, methods=["GET"])
@login_required
@permissions.edit_submission.require(403)
def list_submission_calls(submission_id: int):
    """Return JSON list of call log entries for a submission (used for live Call Log tab refresh)."""
    user = current_user._get_current_object()
    submission = models.Submission.query.filter_by(id=submission_id, deployment_id=user.deployment_id).first_or_404()
    calls = query_calls_for_submission(submission).all()
    return jsonify(
        {
            "status": "ok",
            "submission_id": submission.id,
            "calls": [serialize_call(c, viewer=user) for c in calls],
        }
    )


def _stream_local_file_with_range(
    file_path: Path,
    content_type: str,
    download_filename: str,
    as_download: bool,
) -> Response:
    file_size = file_path.stat().st_size
    range_header = request.headers.get("Range")
    disposition_type = "attachment" if as_download else "inline"

    common_headers = {
        "Accept-Ranges": "bytes",
        "Cache-Control": "private, no-store",
        "Content-Disposition": f'{disposition_type}; filename="{download_filename}"',
    }

    if range_header:
        try:
            byte_range = parse_byte_range(range_header, file_size)
        except ValueError:
            resp = Response(status=HTTPStatus.REQUESTED_RANGE_NOT_SATISFIABLE)
            resp.headers["Content-Range"] = f"bytes */{file_size}"
            resp.headers["Accept-Ranges"] = "bytes"
            return resp

        if byte_range is not None:
            start, end = byte_range
            chunk_length = end - start + 1

            def generate_partial():
                with open(file_path, "rb") as fh:
                    fh.seek(start)
                    remaining = chunk_length
                    while remaining > 0:
                        read_len = min(STREAM_CHUNK_SIZE, remaining)
                        chunk = fh.read(read_len)
                        if not chunk:
                            break
                        remaining -= len(chunk)
                        yield chunk

            headers = dict(common_headers)
            headers["Content-Range"] = f"bytes {start}-{end}/{file_size}"
            headers["Content-Length"] = str(chunk_length)
            return Response(
                stream_with_context(generate_partial()),
                status=HTTPStatus.PARTIAL_CONTENT,
                mimetype=content_type,
                headers=headers,
                direct_passthrough=True,
            )

    def generate_full():
        with open(file_path, "rb") as fh:
            while True:
                chunk = fh.read(STREAM_CHUNK_SIZE)
                if not chunk:
                    break
                yield chunk

    headers = dict(common_headers)
    headers["Content-Length"] = str(file_size)
    return Response(
        stream_with_context(generate_full()),
        status=HTTPStatus.OK,
        mimetype=content_type,
        headers=headers,
        direct_passthrough=True,
    )


def _stream_s3_file_with_range(
    s3_uri: str,
    content_type: str,
    download_filename: str,
    as_download: bool,
) -> Response:
    without_scheme = s3_uri[len("s3://") :]
    bucket, _, s3_key = without_scheme.partition("/")
    s3_client = boto3.client(
        "s3",
        aws_access_key_id=current_app.config.get("AWS_ACCESS_KEY_ID"),
        aws_secret_access_key=current_app.config.get("AWS_SECRET_ACCESS_KEY"),
        region_name=current_app.config.get("AWS_DEFAULT_REGION"),
        endpoint_url=current_app.config.get("AWS_ENDPOINT_URL") or None,
    )

    range_header = request.headers.get("Range")
    get_kwargs = {"Bucket": bucket, "Key": s3_key}
    if range_header:
        get_kwargs["Range"] = range_header

    try:
        s3_obj = s3_client.get_object(**get_kwargs)
    except Exception as exc:
        logger.warning("S3 audio fetch failed for %s: %s", s3_uri, exc)
        abort(HTTPStatus.NOT_FOUND)

    disposition_type = "attachment" if as_download else "inline"
    headers = {
        "Accept-Ranges": "bytes",
        "Cache-Control": "private, no-store",
        "Content-Disposition": f'{disposition_type}; filename="{download_filename}"',
    }
    if "ContentLength" in s3_obj:
        headers["Content-Length"] = str(s3_obj["ContentLength"])
    if "ContentRange" in s3_obj:
        headers["Content-Range"] = s3_obj["ContentRange"]

    status_code = HTTPStatus.PARTIAL_CONTENT if "ContentRange" in s3_obj else HTTPStatus.OK
    body = s3_obj["Body"]

    def generate_s3():
        try:
            while True:
                chunk = body.read(STREAM_CHUNK_SIZE)
                if not chunk:
                    break
                yield chunk
        finally:
            body.close()

    return Response(
        stream_with_context(generate_s3()),
        status=status_code,
        mimetype=content_type,
        headers=headers,
        direct_passthrough=True,
    )


@route(bp, "/api/calls/<int:call_id>/audio", strict_slashes=False, methods=["GET"])
def stream_call_audio(call_id: int):
    """Stream a recorded call audio file with full HTTP Range / 206 Partial Content scrubbing support."""
    user, _ = _resolve_authenticated_clerk()
    if user is None:
        return redirect_or_unauthorized()

    call_record = (
        models.ContactHistory.query.options(joinedload(models.ContactHistory.user))
        .filter_by(id=call_id)
        .first_or_404()
    )
    if not call_record.has_audio:
        abort(HTTPStatus.NOT_FOUND)

    if not _can_listen_call_audio(user, call_record):
        abort(HTTPStatus.FORBIDDEN)

    as_download = request.args.get("download") in ("1", "true", "yes")
    if as_download and not _can_download_call_audio(user):
        abort(HTTPStatus.FORBIDDEN)

    content_type = call_record.audio_content_type or "audio/mp4"
    ext = os.path.splitext(call_record.audio_file_path)[1] or ".m4a"
    download_filename = secure_filename(call_record.audio_original_filename or "") or f"call_{call_record.id}{ext}"

    if call_record.audio_file_path.startswith("s3://"):
        return _stream_s3_file_with_range(
            call_record.audio_file_path,
            content_type=content_type,
            download_filename=download_filename,
            as_download=as_download,
        )

    base_dir = Path(current_app.config["CALL_RECORDINGS_UPLOAD_PATH"]).resolve()
    full_path = (base_dir / call_record.audio_file_path).resolve()
    try:
        full_path.relative_to(base_dir)
    except ValueError:
        abort(HTTPStatus.FORBIDDEN)

    if not full_path.is_file():
        abort(HTTPStatus.NOT_FOUND)

    return _stream_local_file_with_range(
        full_path,
        content_type=content_type,
        download_filename=download_filename,
        as_download=as_download,
    )


def redirect_or_unauthorized():
    if request.accept_mimetypes.best == "application/json" or _extract_bearer_token():
        return jsonify({"status": "error", "message": _("Authentication required.")}), HTTPStatus.UNAUTHORIZED
    abort(HTTPStatus.FORBIDDEN)
