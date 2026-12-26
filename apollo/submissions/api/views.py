# -*- coding: utf-8 -*-
import json
from http import HTTPStatus
from itertools import chain
from pathlib import Path
from uuid import uuid4

from flask import g, jsonify, request
from flask_apispec import MethodResource, marshal_with, use_kwargs
from flask_babel import gettext
from flask_jwt_extended import get_jwt_identity, jwt_required
from flask_security.decorators import login_required
from marshmallow import ValidationError
from slugify import slugify
from sqlalchemy.exc import ProgrammingError
from sqlalchemy.orm.exc import NoResultFound
from webargs import fields

from apollo.api.common import BaseListResource
from apollo.api.decorators import protect
from apollo.core import csrf, db
from apollo.deployments.models import Event
from apollo.formsframework.forms import filter_form, filter_participants
from apollo.formsframework.models import Form
from apollo.frontend import permissions
from apollo.frontend.helpers import DictDiffer
from apollo.odk.utils import make_message_text
from apollo.participants.models import Participant
from apollo.services import messages
from apollo.submissions.api.schema import SubmissionSchema
from apollo.submissions.models import QUALITY_STATUSES, Submission, SubmissionImageAttachment, SubmissionVersion
from apollo.submissions.qa.query_builder import get_inline_qa_status, qa_status
from apollo.submissions.qa_flags import build_flag_entry, same_linked_flag, sanitize_linked_flag
from apollo.utils import current_timestamp


def update_submission_version(submission):
    """Update the submission version."""
    submission = Submission.query.get(submission.id)
    db.session.refresh(submission)

    # save actual version data
    data_fields = submission.form.tags
    version_data = {k: submission.data.get(k) for k in data_fields if k in submission.data}

    if submission.form.form_type == "INCIDENT":
        if submission.incident_status:
            version_data["status"] = submission.incident_status.code

        if submission.incident_description:
            version_data["description"] = submission.incident_description

    # get previous version
    previous = (
        SubmissionVersion.query.filter(SubmissionVersion.submission == submission)
        .order_by(SubmissionVersion.timestamp.desc())
        .first()
    )

    if previous:
        diff = DictDiffer(version_data, previous.data)

        # don't do anything if the data wasn't changed
        if not diff.added() and not diff.removed() and not diff.changed():
            return

    channel = "PWA"
    identity = submission.participant.participant_id

    version = SubmissionVersion(
        submission_id=submission.id,
        data=version_data,
        timestamp=current_timestamp(),
        channel=channel,
        identity=identity,
        deployment_id=submission.deployment_id,
    )
    version.save()


@marshal_with(SubmissionSchema)
@use_kwargs({"event_id": fields.Int()}, location="query")
class SubmissionItemResource(MethodResource):
    @protect
    def get(self, submission_id, **kwargs):
        deployment = getattr(g, "deployment", None)

        event_id = kwargs.get("event_id")
        if event_id is None:
            event = getattr(g, "event", None)
            event_id = event.id if event else None

        deployment_id = deployment.id if deployment else None

        submission = Submission.query.filter_by(
            deployment_id=deployment_id, event_id=event_id, id=submission_id
        ).first_or_404()

        return submission


@use_kwargs(
    {"event_id": fields.Int(), "form_id": fields.Int(required=True), "submission_type": fields.Str()}, location="query"
)
class SubmissionListResource(BaseListResource):
    schema = SubmissionSchema()

    @protect
    def get_items(self, **kwargs):
        deployment = getattr(g, "deployment", None)
        deployment_id = deployment.id if deployment else None

        form_id = kwargs.get("form_id")

        event_id = kwargs.get("event_id")
        if not event_id:
            event = getattr(g, "event", None)
            event_id = event.id if event else None

        query = Submission.query.filter_by(deployment_id=deployment_id, event_id=event_id, form_id=form_id)

        submission_type = kwargs.get("submission_type")
        if submission_type:
            query = query.filter_by(submission_type=submission_type)

        return query


def resolve_incident_form_id_for_checklist(form: Form, participant: Participant = None):
    """Return the Critical Incident form ID configured for ``form`` (or fallback to the event's INCIDENT form)."""
    if form is None:
        return None

    configured_id = (form.data or {}).get("incident_form_id")
    if configured_id:
        try:
            inc_form = Form.query.filter(
                Form.id == int(configured_id),
                Form.form_type == "INCIDENT",
                Form.is_hidden == False,  # noqa
            ).first()
            if inc_form is not None:
                return inc_form.id
        except (TypeError, ValueError):
            pass

    query = Form.query.join(Event, Form.events).filter(
        Form.form_type == "INCIDENT",
        Form.is_hidden == False,  # noqa
        Event.is_hidden == False,  # noqa
    )
    if participant is not None:
        inc_form = (
            query.filter(Event.participant_set_id == participant.participant_set_id)
            .order_by(Form.id.asc())
            .first()
        )
        if inc_form is not None:
            return inc_form.id

    form_event_ids = [ev.id for ev in (form.events or []) if not ev.is_hidden]
    if form_event_ids:
        inc_form = query.filter(Event.id.in_(form_event_ids)).order_by(Form.id.asc()).first()
        if inc_form is not None:
            return inc_form.id

    return None


def extract_submission_flags(submission: Submission, participant: Participant = None):
    """Return detailed flag entries for all FLAGGED QA checks on a checklist submission."""
    if submission is None or submission.form is None:
        return []

    form = submission.form
    form_type_code = getattr(form.form_type, "code", str(form.form_type))
    if form_type_code != "CHECKLIST" or not form.quality_checks:
        return []

    incident_form_id = resolve_incident_form_id_for_checklist(form, participant or submission.participant)
    fields_by_tag = {tag: (form.get_field_by_tag(tag) or {}) for tag in (form.tags or [])}
    verified_fields = set(submission.verified_fields or [])

    flags = []
    for check in form.quality_checks:
        try:
            result, used_tags = get_inline_qa_status(submission, check)
        except Exception:
            continue

        if result is True and not set(used_tags).issubset(verified_fields):
            flags.append(
                build_flag_entry(
                    check=check,
                    used_tags=used_tags,
                    fields_by_tag=fields_by_tag,
                    submission_data=submission.data or {},
                    incident_form_id=incident_form_id,
                )
            )

    return flags


@jwt_required()
def checklist_qa_status(uuid):
    """Retrieve QA status for a checklist."""
    participant_uuid = get_jwt_identity()

    try:
        participant = Participant.query.filter_by(uuid=participant_uuid).one()
    except NoResultFound:
        response_body = {"message": gettext("Invalid participant"), "status": "error"}

        response = jsonify(response_body)
        response.status_code = HTTPStatus.BAD_REQUEST
        return response

    try:
        submission = Submission.query.filter_by(uuid=uuid, participant_id=participant.id).one()
    except NoResultFound:
        response_body = {"message": gettext("Invalid checklist"), "status": "error"}

        response = jsonify(response_body)
        response.status_code = HTTPStatus.BAD_REQUEST
        return response

    form = submission.form
    submission_qa_status = (
        [qa_status(submission, check) for check in form.quality_checks] if form.quality_checks else []
    )
    passed_qa = QUALITY_STATUSES["FLAGGED"] not in submission_qa_status
    flags = extract_submission_flags(submission, participant)

    response_body = {"message": gettext("Ok"), "status": "ok", "passedQA": passed_qa, "flags": flags}

    return jsonify(response_body)


@csrf.exempt
@jwt_required()
def submission():
    """Process a submission."""
    request_data = None
    if request.form and request.form.get("submission"):
        try:
            request_data = json.loads(request.form.get("submission"))
        except Exception:
            request_data = None
    elif request.is_json:
        request_data = request.get_json(silent=True)

    if not isinstance(request_data, dict):
        response_body = {"message": gettext("Invalid data sent"), "status": "error"}

        response = jsonify(response_body)
        response.status_code = HTTPStatus.BAD_REQUEST
        return response

    participant_uuid = get_jwt_identity()

    try:
        participant = Participant.query.filter_by(uuid=participant_uuid).one()
    except NoResultFound:
        response_body = {"message": gettext("Invalid participant"), "status": "error"}

        response = jsonify(response_body)
        response.status_code = HTTPStatus.BAD_REQUEST
        return response

    return process_participant_submission(participant, request_data, request.files)


def process_participant_submission(participant: Participant, request_data: dict, files):
    """Validate and persist a checklist, survey, or incident submission for ``participant``."""
    form_id = request_data.get("form")
    form_serial = request_data.get("serial")
    payload = request_data.get("data")
    if not isinstance(payload, dict):
        response_body = {"message": gettext("Invalid data sent"), "status": "error"}
        response = jsonify(response_body)
        response.status_code = HTTPStatus.BAD_REQUEST
        return response
    raw_linked_flag = request_data.get("linked_flag")
    raw_client_sub_id = request_data.get("client_submission_id")
    client_submission_id = (
        str(raw_client_sub_id).strip()[:128]
        if isinstance(raw_client_sub_id, str) and raw_client_sub_id.strip()
        else None
    )

    linked_checklist_event = None
    form = filter_form(form_id)
    if form is None and form_id:
        form = (
            Form.query.join(Event, Form.events)
            .filter(
                Form.id == form_id,
                Form.is_hidden == False,  # noqa
                Event.participant_set_id == participant.participant_set_id,
                Event.is_hidden == False,  # noqa
            )
            .first()
        )
    if form is None and form_id and isinstance(raw_linked_flag, dict):
        chk_id = raw_linked_flag.get("checklist_form_id")
        if chk_id:
            chk_form = (
                Form.query.join(Event, Form.events)
                .filter(
                    Form.id == chk_id,
                    Form.is_hidden == False,  # noqa
                    Event.participant_set_id == participant.participant_set_id,
                    Event.is_hidden == False,  # noqa
                )
                .first()
            )
            if chk_form is not None and str((chk_form.data or {}).get("incident_form_id") or "") == str(form_id):
                form = Form.query.filter(
                    Form.id == form_id,
                    Form.form_type == "INCIDENT",
                    Form.is_hidden == False,  # noqa
                ).first()
                if form is not None:
                    linked_checklist_event = (
                        Event.query.filter(
                            Event.forms.contains(chk_form),
                            Event.participant_set_id == participant.participant_set_id,
                            Event.is_hidden == False,  # noqa
                        )
                        .order_by(Event.end.desc(), Event.id.desc())
                        .first()
                    )
    if form is None:
        response_body = {"message": gettext("Invalid form"), "status": "error"}

        response = jsonify(response_body)
        response.status_code = HTTPStatus.BAD_REQUEST
        return response

    # Ensure the participant belongs to an active event that uses this form
    current_event = getattr(g, "event", Event.default())
    current_events = Event.overlapping_events(current_event)
    event_ids = current_events.with_entities(Event.id)

    has_event_for_form = linked_checklist_event is not None or (
        Event.query.filter(
            Event.forms.contains(form),
            Event.participant_set_id == participant.participant_set_id,
            Event.is_hidden == False,  # noqa
        ).first()
        is not None
    )
    if not has_event_for_form:
        response_body = {"message": gettext("Invalid participant"), "status": "error"}

        response = jsonify(response_body)
        response.status_code = HTTPStatus.BAD_REQUEST
        return response

    # validate payload
    schema_class = form.create_schema()
    try:
        data = schema_class().load(payload)
    except ValidationError as ex:
        error_fields = sorted(ex.messages.keys())
        response_body = {
            "message": gettext("Invalid value(s) for: %(fields)s", fields=",".join(error_fields)),
            "status": "error",
            "errorFields": error_fields,
        }

        response = jsonify(response_body)
        response.status_code = HTTPStatus.BAD_REQUEST
        return response

    if form.form_type == "CHECKLIST":
        # when searching for the submission, take into cognisance
        # that the submission may be in one of several concurrent
        # events (or the participant's assigned event for this form)
        submission = (
            Submission.query.filter(
                Submission.participant_id == participant.id,
                Submission.form_id == form.id,
                Submission.submission_type == "O",
                Submission.event_id.in_(event_ids),
            )
            .order_by(Submission.id.desc())
            .first()
        )
        if submission is None:
            submission = (
                Submission.query.filter(
                    Submission.participant_id == participant.id,
                    Submission.form_id == form.id,
                    Submission.submission_type == "O",
                )
                .order_by(Submission.id.desc())
                .first()
            )
        if submission is None and participant.location is not None:
            event = (
                Event.query.filter(
                    Event.forms.contains(form),
                    Event.participant_set_id == participant.participant_set_id,
                    Event.is_hidden == False,  # noqa
                )
                .order_by(Event.end.desc(), Event.id.desc())
                .first()
            )
            if event is not None:
                submission = Submission(
                    submission_type="O",
                    form=form,
                    participant=participant,
                    location=participant.location,
                    created=current_timestamp(),
                    event=event,
                    deployment_id=event.deployment_id,
                    data={},
                )
                submission.save()
                master_sub = Submission.query.filter_by(
                    form_id=form.id,
                    participant_id=None,
                    location_id=participant.location.id,
                    deployment_id=event.deployment_id,
                    event_id=event.id,
                    submission_type="M",
                ).first()
                if master_sub is None:
                    master_sub = Submission(
                        form_id=form.id,
                        participant_id=None,
                        location_id=participant.location.id,
                        deployment_id=event.deployment_id,
                        event_id=event.id,
                        submission_type="M",
                        data={},
                    )
                    master_sub.save()

    elif form.form_type == "SURVEY":
        submission = (
            Submission.query.filter(
                Submission.participant_id == participant.id,
                Submission.form_id == form.id,
                Submission.submission_type == "O",
                Submission.serial_no == form_serial,
                Submission.event_id.in_(event_ids),
            )
            .order_by(Submission.id.desc())
            .first()
        )
        if submission is None:
            submission = (
                Submission.query.filter(
                    Submission.participant_id == participant.id,
                    Submission.form_id == form.id,
                    Submission.submission_type == "O",
                    Submission.serial_no == form_serial,
                )
                .order_by(Submission.id.desc())
                .first()
            )
    else:
        linked_flag = None
        if raw_linked_flag is not None:
            linked_flag = sanitize_linked_flag(raw_linked_flag)
            if linked_flag is None:
                response_body = {"message": gettext("Invalid linked checklist flag"), "status": "error"}
                response = jsonify(response_body)
                response.status_code = HTTPStatus.BAD_REQUEST
                return response

            linked_chk = None
            if linked_flag.get("checklist_submission_uuid"):
                linked_chk = Submission.query.filter_by(
                    uuid=linked_flag["checklist_submission_uuid"],
                    participant_id=participant.id,
                    submission_type="O",
                ).first()
            if linked_chk is None:
                linked_chk = (
                    Submission.query.filter_by(
                        participant_id=participant.id,
                        form_id=linked_flag["checklist_form_id"],
                        submission_type="O",
                    )
                    .order_by(Submission.id.desc())
                    .first()
                )
            if linked_chk is None:
                response_body = {"message": gettext("Invalid checklist"), "status": "error"}
                response = jsonify(response_body)
                response.status_code = HTTPStatus.BAD_REQUEST
                return response

            linked_flag["checklist_submission_uuid"] = str(linked_chk.uuid) if linked_chk.uuid else None

        # Prefer the linked checklist submission's event so the incident always lands
        # in the exact same event being monitored on the Apollo dashboard.
        event = None
        if raw_linked_flag is not None and linked_chk is not None and linked_chk.event and not linked_chk.event.is_hidden:
            event = linked_chk.event

        if event is None:
            event = (
                current_events.join(Event.forms)
                .filter(Event.forms.contains(form), Event.participant_set_id == participant.participant_set_id)
                .order_by(Event.end.desc())
                .first()
            )
        if event is None:
            event = (
                Event.query.join(Event.forms)
                .filter(
                    Event.forms.contains(form),
                    Event.participant_set_id == participant.participant_set_id,
                    Event.is_hidden == False,  # noqa
                )
                .order_by(Event.end.desc(), Event.id.desc())
                .first()
            )

        if event is None:
            event = linked_checklist_event

        if event is None:
            submission = None
        else:
            # Ensure the incident form is attached to the event so it appears under Critical Incidents menu/list
            if form not in event.forms:
                event.forms.append(form)
                db.session.add(event)

            target_location = (
                (linked_chk.location if (raw_linked_flag is not None and linked_chk is not None) else None)
                or participant.location
            )
            if target_location is None and event.location_set_id:
                from apollo.locations.models import Location as LocationModel

                target_location = (
                    LocationModel.query.filter_by(location_set_id=event.location_set_id)
                    .order_by(LocationModel.id.asc())
                    .first()
                )

            existing_linked_incident = None
            if linked_flag is not None or client_submission_id is not None:
                candidate_incidents = (
                    Submission.query.filter_by(
                        participant_id=participant.id,
                        form_id=form.id,
                        event_id=event.id,
                        submission_type="O",
                    )
                    .order_by(Submission.id.desc())
                    .all()
                )
                for cand in candidate_incidents:
                    cand_extra = cand.extra_data or {}
                    if linked_flag is not None and same_linked_flag(cand_extra.get("linked_flag"), linked_flag):
                        existing_linked_incident = cand
                        break
                    if (
                        client_submission_id is not None
                        and cand_extra.get("client_submission_id") == client_submission_id
                    ):
                        existing_linked_incident = cand
                        break

            auto_desc = None
            if linked_flag is not None:
                tag_str = ", ".join(linked_flag.get("tags") or [])
                desc_str = linked_flag.get("qa_description") or linked_flag.get("qa_check_name") or ""
                auto_desc = f"[{tag_str}] {desc_str}".strip() if tag_str else desc_str

            if existing_linked_incident is not None:
                submission = existing_linked_incident
                if submission.location is None and target_location is not None:
                    submission.location = target_location
                if not submission.incident_description and auto_desc:
                    submission.incident_description = auto_desc
                if client_submission_id is not None:
                    merged_extra = dict(submission.extra_data or {})
                    merged_extra["client_submission_id"] = client_submission_id
                    submission.extra_data = merged_extra
            else:
                initial_extra = {}
                if linked_flag is not None:
                    initial_extra["linked_flag"] = linked_flag
                if client_submission_id is not None:
                    initial_extra["client_submission_id"] = client_submission_id
                submission = Submission(
                    submission_type="O",
                    form=form,
                    participant=participant,
                    location=target_location,
                    created=current_timestamp(),
                    event=event,
                    deployment_id=event.deployment_id,
                    data={},
                    extra_data=initial_extra,
                    incident_description=auto_desc,
                )

    # if submission is None, there's no submission
    if submission is None:
        response_body = {"message": gettext("Could not update data. Please check your ID"), "status": "error"}
        response = jsonify(response_body)
        response.status_code = HTTPStatus.BAD_REQUEST
        return response

    data = submission.data.copy() if submission.data else {}
    payload2 = payload.copy()
    location_data = payload2.pop("location", None)
    for tag in form.tags:
        field = form.get_field_by_tag(tag)
        if field["type"] == "multiselect":
            value = payload.get(tag)
            if value is not None:
                try:
                    if not value:
                        del payload2[tag]
                    else:
                        payload2[tag] = sorted(value)
                except Exception:
                    pass
        elif field["type"] == "integer":
            value = payload.get(tag)
            if value is not None:
                try:
                    payload2[tag] = int(value)
                except ValueError:
                    # invalid value
                    payload2.pop(tag, None)

    attachments = []
    deleted_attachments = []
    collected_uploads = set()
    for tag, wrapper in (files.items() if files else []):
        if tag not in form.tags:
            continue
        original_field_data = submission.data.get(tag)
        identifier = uuid4()

        # process only image uploads
        if wrapper and wrapper.mimetype.startswith("image/"):
            # mark the original image attachment for deletion
            if original_field_data is not None:
                original_attachment = SubmissionImageAttachment.query.filter_by(uuid=original_field_data).first()
                if original_attachment is not None:
                    deleted_attachments.append(original_attachment)

            if wrapper.filename != "":
                data[tag] = identifier.hex
                collected_uploads.add(tag)
                attachments.append(SubmissionImageAttachment(photo=wrapper, submission=submission, uuid=identifier))

    db.session.add_all(attachments)
    for attachment in deleted_attachments:
        db.session.delete(attachment)

    if data != payload2 or submission.id is None:
        data.update(payload2)
        submission.participant_updated = current_timestamp()
        submission.update_group_timestamps(data)
        geopoint = (
            "SRID=4326; POINT({lon:f} {lat:f})".format(lat=location_data[1], lon=location_data[0])
            if location_data is not None
            else None
        )

        if submission.id is None:
            submission.data = data
            if geopoint is not None:
                submission.geom = geopoint
            submission.save()
        else:
            query = Submission.query.filter_by(id=submission.id)
            update_params = {
                "data": data,
                "unreachable": False,
                "participant_updated": submission.participant_updated,
            }
            if submission.location_id is not None:
                update_params["location_id"] = submission.location_id
            if submission.incident_description is not None:
                update_params["incident_description"] = submission.incident_description
            if geopoint is not None:
                update_params["geom"] = geopoint
            update_params["extra_data"] = (submission.extra_data or {}).copy()
            query.update(update_params, synchronize_session="fetch")
            db.session.commit()

        db.session.refresh(submission)
        submission.update_related(data)
        if submission.master is not None:
            submission.update_master_offline_status()
        update_submission_version(submission)

    message_text = make_message_text(form, participant, data, serial=form_serial)
    sender = participant.primary_phone or participant.participant_id
    message = messages.log_message(
        event=submission.event, direction="IN", text=message_text, sender=sender, message_type="API"
    )
    message.participant = participant
    message.submission_id = submission.id
    message.save()

    posted_fields = []
    for group in ((form.data or {}).get("groups") or []):
        group_fields = []
        tags = form.get_group_tags(group["name"])
        for tag in tags:
            field_data = payload2.get(tag)
            field = form.get_field_by_tag(tag)
            if field["type"] == "multiselect" and field_data != []:
                group_fields.append(tag)
            elif field["type"] == "image":
                if tag in collected_uploads:
                    group_fields.append(tag)
            elif field["type"] != "multiselect" and field_data is not None:
                group_fields.append(tag)
        posted_fields.append(group_fields)

    submission_qa_status = (
        [qa_status(submission, check) for check in form.quality_checks] if form.quality_checks else []
    )
    passed_qa = QUALITY_STATUSES["FLAGGED"] not in submission_qa_status
    flags = extract_submission_flags(submission, participant)

    # return the submission ID so that any updates
    # (for example, sending attachments) can be done
    response_body = {
        "message": gettext("Data successfully submitted"),
        "status": "ok",
        "submission": submission.id,
        "postedFields": posted_fields,
        "passedQA": passed_qa,
        "flags": flags,
        "linked_flag": (submission.extra_data or {}).get("linked_flag"),
        "_id": submission.uuid,
    }

    return jsonify(response_body)


@csrf.exempt
@login_required
@use_kwargs(
    {
        "event": fields.Int(required=True),
        "form": fields.Int(required=True),
        "fields": fields.DelimitedList(fields.Str()),
    }
)
def get_image_manifest(**kwargs):
    """Generate image manifest."""
    if not permissions.export_submissions.can():
        response_body = {"images": [], "status": "error"}
        response = jsonify(response_body)
        response.status_code = HTTPStatus.FORBIDDEN
        return response

    def _generate_filename(attachment: SubmissionImageAttachment, tag=None):
        extension = Path(attachment.photo.filename).suffix
        parts = [
            attachment.submission.event.name,
            attachment.submission.form.name,
            attachment.submission.participant.participant_id,
        ]
        if tag:
            parts.append(tag)
        else:
            image_fields = attachment.submission.get_image_data_fields()

            # deal with orphan attachments and edge cases
            if not image_fields:
                return ""
            image_field = image_fields.get(attachment.uuid.hex)
            if not image_field:
                return ""

            associated_tag = image_field.get("tag")
            parts.append(associated_tag)

        filename = slugify("-".join(parts)) + extension
        return filename.lower()

    params = {"event_id": kwargs.get("event"), "form_id": kwargs.get("form"), "submission_type": "O"}

    if kwargs.get("fields"):
        submissions = Submission.query.filter_by(**params)
        entities = [Submission.data[tag] for tag in kwargs.get("fields")]
        attachment_uuids = list(chain(*submissions.with_entities(*entities)))
        attachment_uuids = [v for v in attachment_uuids if v]
        attachments = SubmissionImageAttachment.query.filter(SubmissionImageAttachment.uuid.in_(attachment_uuids)).join(
            SubmissionImageAttachment.submission
        )
    else:
        attachments = SubmissionImageAttachment.query.join(SubmissionImageAttachment.submission).filter_by(**params)

    query = attachments.join(Submission.event).join(Submission.participant).join(Submission.form)

    try:
        dataset = [
            {"url": attachment.photo.url, "filename": _generate_filename(attachment, kwargs.get("field"))}
            for attachment in query
        ]
    except ProgrammingError:
        response = jsonify(
            {
                "images": [],
                "status": "error",
            }
        )
        response.status_code = HTTPStatus.UNPROCESSABLE_ENTITY

        return response

    # prune orphans
    dataset = [record for record in dataset if record["filename"] != ""]

    response = jsonify({"images": dataset, "status": "ok"})
    response.status_code = HTTPStatus.OK

    return response
