# -*- coding: utf-8 -*-
"""Flask-Admin view for monitoring paired clerk phones, incoming/outgoing calls, and call recordings."""

from __future__ import annotations

from datetime import datetime, timedelta

import sqlalchemy as sa
from flask import current_app, flash, redirect, request, url_for
from flask_admin import BaseView, expose
from flask_babel import gettext as _
from flask_security import current_user
from flask_security.utils import url_for_security
from sqlalchemy import case, func
from sqlalchemy.orm import joinedload

from apollo import models
from apollo.calls.helpers import format_duration
from apollo.calls.models import ClerkDevice, now_naive_utc
from apollo.calls.monitoring import get_live_phone_states_for_devices
from apollo.calls.views_calls import unpair_clerk_devices
from apollo.core import db


def _format_file_size(num_bytes: int | None) -> str:
    if not num_bytes or num_bytes <= 0:
        return ""
    if num_bytes < 1024:
        return f"{num_bytes} B"
    kb = num_bytes / 1024.0
    if kb < 1024:
        return f"{kb:.1f} KB"
    mb = kb / 1024.0
    return f"{mb:.2f} MB"


def _parse_date_param(raw_date: str | None) -> datetime | None:
    if not raw_date:
        return None
    try:
        return datetime.strptime(raw_date.strip(), "%Y-%m-%d")
    except ValueError:
        return None


class CompanionCallsAdminView(BaseView):
    """Admin dashboard showing paired clerk phones, incoming/outgoing calls, and inline audio playback."""

    def is_accessible(self):
        if current_user.is_anonymous:
            return False
        return current_user.is_admin()

    def inaccessible_callback(self, name, **kwargs):
        return redirect(url_for_security("login", next=request.url))

    @expose("/", methods=["GET"])
    def index(self):
        deployment = current_user.deployment
        device_scope = (request.args.get("devices") or "active").strip().lower()
        selected_clerk_id = request.args.get("clerk_id", type=int)
        selected_direction = (request.args.get("direction") or "").strip().upper()
        selected_caller_match = (request.args.get("caller_match") or "").strip().lower()
        selected_status = (request.args.get("status") or "").strip().upper()
        selected_audio = (request.args.get("audio") or "").strip().lower()
        date_from_str = (request.args.get("date_from") or "").strip()
        date_to_str = (request.args.get("date_to") or "").strip()
        search_q = (request.args.get("q") or "").strip()
        page = max(1, request.args.get("page", default=1, type=int))
        per_page = int(current_app.config.get("PAGE_SIZE", 25))

        # 1. Paired Clerk Devices Query
        devices_query = (
            ClerkDevice.query.options(joinedload(ClerkDevice.user))
            .filter(ClerkDevice.deployment_id == deployment.id)
        )
        if device_scope != "all":
            devices_query = devices_query.filter(ClerkDevice.is_active.is_(True))

        paired_devices = devices_query.order_by(
            ClerkDevice.is_active.desc(),
            ClerkDevice.last_seen_at.desc(),
        ).all()
        live_phone_map = get_live_phone_states_for_devices(deployment.id, paired_devices)

        # 2. Per-Clerk Aggregated Call & Recording Metrics
        has_audio_cond = sa.and_(
            models.ContactHistory.audio_file_path.isnot(None),
            models.ContactHistory.audio_file_path != "",
        )
        is_companion_call_cond = models.ContactHistory.status.isnot(None)

        stats_rows = (
            db.session.query(
                models.ContactHistory.user_id.label("user_id"),
                func.count(models.ContactHistory.id).label("total_calls"),
                func.sum(
                    case((models.ContactHistory.call_direction == "INCOMING", 1), else_=0)
                ).label("incoming_calls"),
                func.sum(
                    case((models.ContactHistory.status == "COMPLETED", 1), else_=0)
                ).label("completed_calls"),
                func.sum(case((has_audio_cond, 1), else_=0)).label("recorded_calls"),
                func.sum(
                    case(
                        (
                            sa.and_(
                                models.ContactHistory.status == "COMPLETED",
                                ~has_audio_cond,
                            ),
                            1,
                        ),
                        else_=0,
                    )
                ).label("missing_audio_completed"),
                func.coalesce(func.sum(models.ContactHistory.duration_seconds), 0).label(
                    "total_duration"
                ),
            )
            .join(models.User, models.ContactHistory.user_id == models.User.id)
            .filter(
                models.User.deployment_id == deployment.id,
                is_companion_call_cond,
            )
            .group_by(models.ContactHistory.user_id)
            .all()
        )

        clerk_stats_map = {}
        total_calls_all = 0
        total_incoming_all = 0
        total_completed_all = 0
        total_recorded_all = 0
        total_duration_all = 0

        for row in stats_rows:
            total_calls = int(row.total_calls or 0)
            incoming_calls = int(row.incoming_calls or 0)
            completed_calls = int(row.completed_calls or 0)
            recorded_calls = int(row.recorded_calls or 0)
            missing_audio = int(row.missing_audio_completed or 0)
            duration_sec = int(row.total_duration or 0)

            total_calls_all += total_calls
            total_incoming_all += incoming_calls
            total_completed_all += completed_calls
            total_recorded_all += recorded_calls
            total_duration_all += duration_sec

            clerk_stats_map[row.user_id] = {
                "total_calls": total_calls,
                "incoming_calls": incoming_calls,
                "outgoing_calls": max(0, total_calls - incoming_calls),
                "completed_calls": completed_calls,
                "recorded_calls": recorded_calls,
                "missing_audio_completed": missing_audio,
                "formatted_talk_time": format_duration(duration_sec),
            }

        active_device_count = ClerkDevice.query.filter_by(
            deployment_id=deployment.id, is_active=True
        ).count()
        recent_cutoff = now_naive_utc() - timedelta(minutes=15)
        recently_online_count = ClerkDevice.query.filter(
            ClerkDevice.deployment_id == deployment.id,
            ClerkDevice.is_active.is_(True),
            ClerkDevice.last_seen_at >= recent_cutoff,
        ).count()

        # 3. Clerks list for the filter dropdown
        clerk_options = (
            models.User.query.filter_by(deployment_id=deployment.id)
            .order_by(models.User.email.asc())
            .all()
        )

        # 4. Filterable Call Recordings & Companion Call Log Query
        calls_query = (
            models.ContactHistory.query.options(
                joinedload(models.ContactHistory.user),
                joinedload(models.ContactHistory.participant).joinedload(models.Participant.location),
                joinedload(models.ContactHistory.submission).joinedload(models.Submission.form),
            )
            .join(models.User, models.ContactHistory.user_id == models.User.id)
            .outerjoin(models.Participant, models.ContactHistory.participant_id == models.Participant.id)
            .filter(models.User.deployment_id == deployment.id)
        )

        if selected_clerk_id:
            calls_query = calls_query.filter(models.ContactHistory.user_id == selected_clerk_id)

        if selected_direction == "INCOMING":
            calls_query = calls_query.filter(models.ContactHistory.call_direction == "INCOMING")
        elif selected_direction == "OUTGOING":
            calls_query = calls_query.filter(
                sa.or_(
                    models.ContactHistory.call_direction.in_(("OUTGOING_WEB", "OUTGOING_DIRECT")),
                    sa.and_(
                        models.ContactHistory.call_direction.is_(None),
                        models.ContactHistory.status.isnot(None),
                    ),
                )
            )
        elif selected_direction == "OUTGOING_WEB":
            calls_query = calls_query.filter(
                sa.or_(
                    models.ContactHistory.call_direction == "OUTGOING_WEB",
                    sa.and_(
                        models.ContactHistory.call_direction.is_(None),
                        models.ContactHistory.status.isnot(None),
                    ),
                )
            )
        elif selected_direction == "OUTGOING_DIRECT":
            calls_query = calls_query.filter(models.ContactHistory.call_direction == "OUTGOING_DIRECT")
        elif selected_direction == "MISSED":
            calls_query = calls_query.filter(
                models.ContactHistory.call_direction == "INCOMING",
                models.ContactHistory.status == "MISSED",
            )

        if selected_caller_match == "matched":
            calls_query = calls_query.filter(models.ContactHistory.participant_id.isnot(None))
        elif selected_caller_match == "unmatched":
            calls_query = calls_query.filter(models.ContactHistory.participant_id.is_(None))

        if selected_status in ("INITIATED", "COMPLETED", "NO_ANSWER", "MISSED", "FAILED"):
            calls_query = calls_query.filter(models.ContactHistory.status == selected_status)
        elif selected_status == "NOTE":
            calls_query = calls_query.filter(models.ContactHistory.status.is_(None))
        else:
            calls_query = calls_query.filter(sa.or_(is_companion_call_cond, has_audio_cond))

        if selected_audio == "with_audio":
            calls_query = calls_query.filter(has_audio_cond)
        elif selected_audio == "missing_audio":
            calls_query = calls_query.filter(
                models.ContactHistory.status == "COMPLETED",
                ~has_audio_cond,
            )

        effective_ts_expr = sa.func.coalesce(models.ContactHistory.started_at, models.ContactHistory.created)
        parsed_from = _parse_date_param(date_from_str)
        if parsed_from is not None:
            calls_query = calls_query.filter(effective_ts_expr >= parsed_from)
        parsed_to = _parse_date_param(date_to_str)
        if parsed_to is not None:
            calls_query = calls_query.filter(effective_ts_expr < (parsed_to + timedelta(days=1)))

        if search_q:
            like_term = f"%{search_q}%"
            search_filters = [
                models.ContactHistory.observer_name.ilike(like_term),
                models.ContactHistory.phone_number.ilike(like_term),
                models.User.email.ilike(like_term),
                models.User.username.ilike(like_term),
                models.User.first_name.ilike(like_term),
                models.User.last_name.ilike(like_term),
                models.Participant.participant_id.ilike(like_term),
            ]
            cleaned_sub = search_q.lstrip("#").strip()
            if cleaned_sub.isdigit():
                search_filters.append(models.ContactHistory.submission_id == int(cleaned_sub))
            calls_query = calls_query.filter(sa.or_(*search_filters))

        calls_query = calls_query.order_by(
            effective_ts_expr.desc(),
            models.ContactHistory.id.desc(),
        )

        calls_pager = calls_query.paginate(page=page, per_page=per_page, error_out=False)

        return self.render(
            "admin/companion_calls.html",
            paired_devices=paired_devices,
            live_phone_map=live_phone_map,
            clerk_stats_map=clerk_stats_map,
            active_device_count=active_device_count,
            recently_online_count=recently_online_count,
            recent_cutoff=recent_cutoff,
            total_calls_all=total_calls_all,
            total_incoming_all=total_incoming_all,
            total_outgoing_all=max(0, total_calls_all - total_incoming_all),
            total_completed_all=total_completed_all,
            total_recorded_all=total_recorded_all,
            total_talk_time_all=format_duration(total_duration_all),
            clerk_options=clerk_options,
            calls_pager=calls_pager,
            device_scope=device_scope,
            selected_clerk_id=selected_clerk_id,
            selected_direction=selected_direction,
            selected_caller_match=selected_caller_match,
            selected_status=selected_status,
            selected_audio=selected_audio,
            date_from_str=date_from_str,
            date_to_str=date_to_str,
            search_q=search_q,
            format_file_size=_format_file_size,
        )

    @expose("/unpair/<int:device_id>", methods=["POST"])
    def force_unpair(self, device_id: int):
        deployment = current_user.deployment
        device = (
            ClerkDevice.query.options(joinedload(ClerkDevice.user))
            .filter_by(id=device_id, deployment_id=deployment.id)
            .first_or_404()
        )
        if device.is_active and device.user:
            unpair_clerk_devices(device.user, reason="admin_unpair", target_device_id=device.id)
            clerk_label = device.user.display_name or device.user.email
            flash(
                _("Unpaired device '%(device)s' from %(clerk)s.", device=device.device_name, clerk=clerk_label),
                "success",
            )
        return redirect(url_for("companioncalls.index"))
