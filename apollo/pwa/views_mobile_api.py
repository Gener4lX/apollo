# -*- coding: utf-8 -*-
"""JSON API endpoints powering the native offline DEOW Mobile App Report section."""

from __future__ import annotations

import json
import logging
from datetime import datetime, timezone
from http import HTTPStatus

from flask import Blueprint, current_app, jsonify, request
from flask_babel import gettext as _
from flask_jwt_extended import create_access_token, get_jwt_identity, jwt_required
from sqlalchemy.orm.exc import NoResultFound

from apollo.core import csrf
from apollo.formsframework.api.schema import FormSchema
from apollo.participants.api.views import _get_existing_submissions, _get_form_data
from apollo.participants.models import Participant
from apollo.submissions.models import Submission
from apollo.pwa.mobile_auth import (
    MobileAuthError,
    extract_bearer_token,
    mask_phone,
    phone_from_claims,
    phone_match_key,
    resolve_observer_phone,
    verify_deow_api_key,
    verify_wp_token,
)
from apollo.pwa.views_pwa import _find_participants_by_phone
from apollo.submissions.api.views import (
    process_participant_submission,
    resolve_incident_form_id_for_checklist,
)

bp = Blueprint("pwa_mobile_api", __name__)
logger = logging.getLogger(__name__)


def _serialize_mobile_participant(participant: Participant) -> dict:
    loc = participant.location
    return {
        "id": participant.id,
        "uuid": str(participant.uuid),
        "participant_id": participant.participant_id,
        "first_name": participant.first_name or "",
        "other_names": participant.other_names or "",
        "last_name": participant.last_name or "",
        "full_name": participant.full_name or participant.first_name or participant.participant_id,
        "location": loc.name if loc else "",
        "location_code": loc.code if loc else "",
        "locale": participant.locale or "en",
        "events": [ev.id for ev in participant.participant_set.events if not ev.is_hidden],
        "event_names": [ev.name for ev in participant.participant_set.events if not ev.is_hidden],
        "extra_data": dict(participant.extra_data) if isinstance(participant.extra_data, dict) else {},
        "location_extra_data": dict(loc.extra_data) if (loc and isinstance(loc.extra_data, dict)) else {},
    }


def _serialize_mobile_form(form, participant: Participant) -> dict:
    dumped = FormSchema().dump(form)
    form_type_code = dumped.get("form_type") or str(getattr(form.form_type, "code", form.form_type))
    resolved_inc_id = (
        resolve_incident_form_id_for_checklist(form, participant)
        if form_type_code == "CHECKLIST"
        else None
    )
    dumped.update(
        {
            "version_identifier": form.version_identifier or "",
            "require_gps": bool(form.require_gps),
            "quality_checks_enabled": bool(form.quality_checks_enabled),
            "quality_checks": list(form.quality_checks or []) if form.quality_checks_enabled else [],
            "resolved_incident_form_id": resolved_inc_id,
        }
    )
    return dumped


def _filter_assigned_forms_for_participant(forms: list, participant: Participant) -> list:
    """Keep checklist forms genuinely assigned to ``participant`` when pre-initialized submissions exist."""
    active_event_ids = [ev.id for ev in participant.participant_set.events if not ev.is_hidden]
    filtered = []
    for f in forms:
        f_type = str(getattr(f.form_type, "code", f.form_type))
        if f_type != "CHECKLIST" or not active_event_ids:
            filtered.append(f)
            continue

        # Check if this checklist has been initialized for specific participants in the event
        any_initialized = (
            Submission.query.filter(
                Submission.form_id == f.id,
                Submission.event_id.in_(active_event_ids),
                Submission.submission_type == "O",
            ).first()
            is not None
        )
        if not any_initialized:
            filtered.append(f)
            continue

        assigned_to_this_observer = (
            Submission.query.filter(
                Submission.form_id == f.id,
                Submission.participant_id == participant.id,
                Submission.submission_type == "O",
            ).first()
            is not None
        )
        if assigned_to_this_observer:
            filtered.append(f)

    return filtered


def _build_observer_bundle(participant: Participant, include_token: bool = True) -> dict:
    raw_forms, serials = _get_form_data(participant)
    forms = _filter_assigned_forms_for_participant(raw_forms, participant)
    try:
        existing_submissions = _get_existing_submissions(participant)
    except Exception:
        logger.exception("Failed loading existing submissions for participant %s", participant.id)
        existing_submissions = []

    serialized_forms = [_serialize_mobile_form(f, participant) for f in forms]
    bundle = {
        "participant": _serialize_mobile_participant(participant),
        "forms": serialized_forms,
        "serials": serials,
        "submissions": existing_submissions,
    }
    if include_token:
        bundle["access_token"] = create_access_token(identity=str(participant.uuid), fresh=True)
    return bundle


@bp.route("/api/mobile/bootstrap/", methods=["POST"])
@csrf.exempt
def mobile_bootstrap():
    """Authenticate DEOW mobile observer by phone + API key and return offline-ready observer bundles."""
    if not current_app.config.get("MOBILE_AUTH_ENABLED"):
        return (
            jsonify({"status": "error", "message": _("Mobile reporting sign-in is currently disabled.")}),
            HTTPStatus.NOT_FOUND,
        )

    body = request.get_json(silent=True) or {}
    expected_api_key = current_app.config.get("DEOW_API_KEY", "")
    provided_api_key = request.headers.get("X-API-Key") or body.get("api_key") or request.args.get("api_key")
    raw_phone = (
        request.headers.get("X-Observer-Phone")
        or body.get("phone")
        or request.args.get("phone")
    )

    try:
        if expected_api_key:
            verify_deow_api_key(provided_api_key, expected_api_key)
            phone = resolve_observer_phone(raw_phone)
        else:
            auth_header = request.headers.get("Authorization")
            if not auth_header and body.get("token"):
                auth_header = f"Bearer {body.get('token')}"
            token = extract_bearer_token(auth_header)
            claims = verify_wp_token(
                token,
                current_app.config["WP_JWT_SECRET"],
                current_app.config.get("WP_JWT_ISSUER", ""),
            )
            phone = phone_from_claims(claims)
    except MobileAuthError as error:
        logger.warning("Mobile API bootstrap rejected: %s", error.message)
        return (
            jsonify(
                {
                    "status": "error",
                    "code": "AUTH_FAILED",
                    "message": _(
                        "Could not verify your sign-in (%(reason)s). Please log into the DEOW app again.",
                        reason=error.message,
                    ),
                }
            ),
            error.status,
        )

    match_key = phone_match_key(phone)
    participants = _find_participants_by_phone(match_key) if match_key else []
    if not participants:
        logger.info("Mobile API bootstrap: no participant for phone %s", mask_phone(phone))
        return (
            jsonify(
                {
                    "status": "error",
                    "code": "NO_OBSERVER_RECORD",
                    "message": _("No observer record is linked to your phone number for the current event."),
                }
            ),
            HTTPStatus.NOT_FOUND,
        )

    observers = [_build_observer_bundle(p, include_token=True) for p in participants]
    return jsonify(
        {
            "status": "ok",
            "observers": observers,
            "server_time": datetime.now(timezone.utc).isoformat(),
        }
    )


@bp.route("/api/mobile/forms/", methods=["GET"])
@csrf.exempt
@jwt_required()
def mobile_refresh_forms():
    """Refresh forms and server submissions for a Bearer-authenticated mobile observer."""
    participant_uuid = get_jwt_identity()
    try:
        participant = Participant.query.filter_by(uuid=participant_uuid).one()
    except NoResultFound:
        return (
            jsonify({"status": "error", "code": "INVALID_PARTICIPANT", "message": _("Invalid observer session.")}),
            HTTPStatus.UNAUTHORIZED,
        )

    return jsonify(
        {
            "status": "ok",
            "observer": _build_observer_bundle(participant, include_token=False),
            "server_time": datetime.now(timezone.utc).isoformat(),
        }
    )


@bp.route("/api/mobile/submissions/", methods=["POST"])
@csrf.exempt
@jwt_required()
def mobile_submit_report():
    """Accept JSON or multipart/form-data checklist/incident submission from DEOWMobileApp."""
    request_data = None
    if request.form and request.form.get("submission"):
        try:
            request_data = json.loads(request.form.get("submission"))
        except Exception:
            request_data = None
    elif request.is_json:
        request_data = request.get_json(silent=True)

    if not isinstance(request_data, dict):
        return (
            jsonify({"status": "error", "message": _("Invalid submission payload.")}),
            HTTPStatus.BAD_REQUEST,
        )

    participant_uuid = get_jwt_identity()
    try:
        participant = Participant.query.filter_by(uuid=participant_uuid).one()
    except NoResultFound:
        return (
            jsonify({"status": "error", "code": "INVALID_PARTICIPANT", "message": _("Invalid observer session.")}),
            HTTPStatus.UNAUTHORIZED,
        )

    return process_participant_submission(participant, request_data, request.files)
