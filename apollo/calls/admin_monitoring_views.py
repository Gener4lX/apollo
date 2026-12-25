# -*- coding: utf-8 -*-
"""Flask-Admin real-time Operations Wallboard for monitoring data clerks, phone health, SLAs, and nudges."""

from __future__ import annotations

from http import HTTPStatus

from flask import jsonify, redirect, request
from flask_admin import BaseView, expose
from flask_babel import gettext as _
from flask_security import current_user
from flask_security.utils import url_for_security
from sqlalchemy.orm import joinedload

from apollo import models
from apollo.calls.models import ClerkDevice
from apollo.calls.monitoring import (
    build_clerk_monitor_snapshot,
    build_clerk_timeline,
    log_clerk_activity,
    send_supervisor_nudges,
)
from apollo.calls.views_calls import unpair_clerk_devices
from apollo.core import csrf


class ClerkMonitorAdminView(BaseView):
    """Real-time Admin command wallboard tracking clerk web activity, phone state, SLAs, and anomalies."""

    def is_accessible(self):
        if current_user.is_anonymous:
            return False
        return current_user.is_admin()

    def inaccessible_callback(self, name, **kwargs):
        return redirect(url_for_security("login", next=request.url))

    @expose("/", methods=["GET"])
    def index(self):
        deployment = current_user.deployment
        window = (request.args.get("window") or "today").strip().lower()
        alert_filter = (request.args.get("alert") or "").strip().upper()
        presence_filter = (request.args.get("presence") or "").strip().upper()
        search_q = (request.args.get("q") or "").strip()

        snapshot = build_clerk_monitor_snapshot(
            deployment_id=deployment.id,
            window=window,
            alert_filter=alert_filter,
            presence_filter=presence_filter,
            search_q=search_q,
        )
        return self.render(
            "admin/clerk_monitor.html",
            snapshot=snapshot,
            selected_window=window,
            selected_alert=alert_filter,
            selected_presence=presence_filter,
            search_q=search_q,
        )

    @expose("/live/", methods=["GET"])
    def live_feed(self):
        deployment = current_user.deployment
        window = (request.args.get("window") or "today").strip().lower()
        alert_filter = (request.args.get("alert") or "").strip().upper()
        presence_filter = (request.args.get("presence") or "").strip().upper()
        search_q = (request.args.get("q") or "").strip()

        snapshot = build_clerk_monitor_snapshot(
            deployment_id=deployment.id,
            window=window,
            alert_filter=alert_filter,
            presence_filter=presence_filter,
            search_q=search_q,
        )
        return jsonify({"status": "ok", **snapshot})

    @expose("/clerk/<int:user_id>/timeline/", methods=["GET"])
    def clerk_timeline(self, user_id: int):
        deployment = current_user.deployment
        data = build_clerk_timeline(deployment.id, user_id, limit=60)
        if data is None:
            return jsonify({"status": "error", "message": _("Clerk not found.")}), HTTPStatus.NOT_FOUND
        return jsonify({"status": "ok", **data})

    @expose("/nudge/", methods=["POST"])
    @csrf.exempt
    def send_nudge(self):
        deployment = current_user.deployment
        sender = current_user._get_current_object()
        payload = request.get_json(silent=True) or request.form.to_dict() or {}

        target_mode = (payload.get("target_mode") or "single").strip().lower()
        severity = (payload.get("severity") or "WARNING").strip().upper()
        title = (payload.get("title") or _("Supervisor Notice")).strip()
        message = (payload.get("message") or "").strip()
        raw_phone = payload.get("send_to_phone", True)
        send_to_phone = str(raw_phone).lower() not in ("0", "false", "no", "off")

        if not message:
            return jsonify({"status": "error", "message": _("Message cannot be empty.")}), HTTPStatus.BAD_REQUEST

        is_broadcast = target_mode in ("online", "all")
        if target_mode == "single":
            try:
                recipient_id = int(payload.get("recipient_id") or 0)
            except (TypeError, ValueError):
                recipient_id = 0
            clerk = models.User.query.filter_by(
                id=recipient_id,
                deployment_id=deployment.id,
                active=True,
            ).first()
            if not clerk:
                return jsonify({"status": "error", "message": _("Target clerk not found.")}), HTTPStatus.NOT_FOUND
            targets = [clerk]
        elif target_mode == "online":
            snap = build_clerk_monitor_snapshot(deployment_id=deployment.id, window="today")
            online_ids = [
                row["user_id"]
                for row in snap["clerks"]
                if row["web_status"] in ("ACTIVE", "IDLE") or row["phone_online"]
            ]
            targets = (
                models.User.query.filter(
                    models.User.deployment_id == deployment.id,
                    models.User.active.is_(True),
                    models.User.id.in_(online_ids),
                ).all()
                if online_ids
                else []
            )
        else:
            targets = models.User.query.filter_by(deployment_id=deployment.id, active=True).all()

        if not targets:
            return (
                jsonify({"status": "error", "message": _("No matching online clerks right now.")}),
                HTTPStatus.BAD_REQUEST,
            )

        stats = send_supervisor_nudges(
            sender=sender,
            deployment_id=deployment.id,
            target_users=targets,
            title=title,
            message=message,
            severity=severity,
            is_broadcast=is_broadcast,
            send_to_phone=send_to_phone,
        )
        log_clerk_activity(
            sender,
            action_type="NUDGE_SENT",
            summary=f"Sent {severity} nudge '{title}' to {stats['created']} clerk(s)",
            details={"target_mode": target_mode, **stats},
        )
        return jsonify(
            {
                "status": "ok",
                "created": stats["created"],
                "phone_pushed": stats["phone_pushed"],
                "message": _(
                    "Sent notice to %(count)d clerk(s) (%(phones)d phone push alerts).",
                    count=stats["created"],
                    phones=stats["phone_pushed"],
                ),
            }
        )

    @expose("/unpair/<int:device_id>/", methods=["POST"])
    @csrf.exempt
    def force_unpair_ajax(self, device_id: int):
        deployment = current_user.deployment
        device = (
            ClerkDevice.query.options(joinedload(ClerkDevice.user))
            .filter_by(id=device_id, deployment_id=deployment.id)
            .first()
        )
        if not device:
            return jsonify({"status": "error", "message": _("Device not found.")}), HTTPStatus.NOT_FOUND
        if device.is_active and device.user:
            unpair_clerk_devices(device.user, reason="admin_unpair", target_device_id=device.id)
        return jsonify({"status": "ok"})
