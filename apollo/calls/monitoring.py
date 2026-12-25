# -*- coding: utf-8 -*-
"""Real-time Redis presence/telemetry store, clerk activity logger, and Admin wallboard aggregator."""

from __future__ import annotations

import json
import logging
import time
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Iterable, List, Optional

import sqlalchemy as sa
from flask import current_app, url_for
from sqlalchemy import case, func
from sqlalchemy.orm import joinedload

from apollo import models
from apollo.calls.fcm import send_call_fcm_push
from apollo.calls.helpers import format_duration
from apollo.calls.models import (
    ClerkActivityLog,
    ClerkDevice,
    SupervisorNudge,
    now_naive_utc,
    to_naive_utc,
)
from apollo.calls.monitoring_rules import (
    MISSING_AUDIO_MIN_DURATION_SECONDS,
    RUBBER_STAMP_DWELL_SECONDS,
    SHORT_CALL_ALERT_SECONDS,
    VALID_NUDGE_SEVERITIES,
    WEB_IDLE_THRESHOLD_SECONDS,
    classify_web_presence,
    evaluate_clerk_anomalies,
    filter_other_submission_viewers,
    format_active_work_duration,
    sanitize_phone_telemetry_payload,
)
from apollo.core import db, red

logger = logging.getLogger(__name__)

# Process-local fallback cache used only if Redis is momentarily unavailable
_LOCAL_MEM_FALLBACK: Dict[str, tuple[float, str]] = {}

WEB_PRESENCE_TTL = 75
SUB_VIEWER_TTL = 55
PHONE_TELEMETRY_TTL = 180
ACTIVE_SEC_TTL = 48 * 3600


def _iso_utc(dt: Optional[datetime]) -> Optional[str]:
    naive = to_naive_utc(dt)
    return f"{naive.isoformat()}Z" if naive is not None else None


def _epoch_utc(dt: Optional[datetime]) -> Optional[float]:
    naive = to_naive_utc(dt)
    if naive is None:
        return None
    return naive.replace(tzinfo=timezone.utc).timestamp()


def _decode_redis_val(raw: Any) -> Optional[str]:
    if raw is None:
        return None
    if isinstance(raw, bytes):
        return raw.decode("utf-8", errors="replace")
    return str(raw)


def _redis_set_json(key: str, data: Dict[str, Any], ttl_seconds: int) -> None:
    encoded = json.dumps(data, separators=(",", ":"))
    try:
        red.setex(key, ttl_seconds, encoded)
    except Exception as exc:
        logger.debug("Redis setex fallback for %s: %s", key, exc)
        _LOCAL_MEM_FALLBACK[key] = (time.time() + ttl_seconds, encoded)


def _redis_get_json(key: str) -> Optional[Dict[str, Any]]:
    raw_text: Optional[str] = None
    try:
        raw_text = _decode_redis_val(red.get(key))
    except Exception:
        entry = _LOCAL_MEM_FALLBACK.get(key)
        if entry and entry[0] > time.time():
            raw_text = entry[1]
    if not raw_text:
        return None
    try:
        parsed = json.loads(raw_text)
        return parsed if isinstance(parsed, dict) else None
    except Exception:
        return None


def _redis_delete(key: str) -> None:
    _LOCAL_MEM_FALLBACK.pop(key, None)
    try:
        red.delete(key)
    except Exception:
        pass


def _redis_incr_active_seconds(deployment_id: int, user_id: int, delta_seconds: int) -> int:
    day_key = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    key = f"apollo:mon:active_sec:{deployment_id}:{day_key}:{user_id}"
    if delta_seconds > 0:
        try:
            new_val = int(red.incrby(key, delta_seconds))
            red.expire(key, ACTIVE_SEC_TTL)
            return new_val
        except Exception:
            entry = _LOCAL_MEM_FALLBACK.get(key)
            cur = int(entry[1]) if (entry and entry[0] > time.time()) else 0
            cur += delta_seconds
            _LOCAL_MEM_FALLBACK[key] = (time.time() + ACTIVE_SEC_TTL, str(cur))
            return cur
    return get_daily_active_seconds(deployment_id, user_id)


def get_daily_active_seconds(deployment_id: int, user_id: int) -> int:
    day_key = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    key = f"apollo:mon:active_sec:{deployment_id}:{day_key}:{user_id}"
    try:
        raw = _decode_redis_val(red.get(key))
        return max(0, int(raw)) if raw else 0
    except Exception:
        entry = _LOCAL_MEM_FALLBACK.get(key)
        if entry and entry[0] > time.time():
            try:
                return max(0, int(entry[1]))
            except ValueError:
                return 0
        return 0


def _sub_viewers_key(deployment_id: int, submission_id: int) -> str:
    return f"apollo:mon:sub_viewers:{deployment_id}:{submission_id}"


def _put_submission_viewer(
    deployment_id: int,
    submission_id: int,
    user_id: int,
    display_name: str,
    state: str,
    now_epoch: float,
) -> None:
    key = _sub_viewers_key(deployment_id, submission_id)
    entry_json = json.dumps(
        {
            "display_name": display_name,
            "state": state,
            "updated_ts": now_epoch,
        },
        separators=(",", ":"),
    )
    try:
        red.hset(key, str(user_id), entry_json)
        red.expire(key, SUB_VIEWER_TTL)
    except Exception:
        existing = _redis_get_json(key) or {}
        existing[str(user_id)] = json.loads(entry_json)
        _LOCAL_MEM_FALLBACK[key] = (time.time() + SUB_VIEWER_TTL, json.dumps(existing))


def _remove_submission_viewer(deployment_id: int, submission_id: int, user_id: int) -> None:
    key = _sub_viewers_key(deployment_id, submission_id)
    try:
        red.hdel(key, str(user_id))
    except Exception:
        existing = _redis_get_json(key)
        if existing and str(user_id) in existing:
            existing.pop(str(user_id), None)
            _LOCAL_MEM_FALLBACK[key] = (time.time() + SUB_VIEWER_TTL, json.dumps(existing))


def _get_submission_viewers_map(deployment_id: int, submission_id: int) -> Dict[str, Dict[str, Any]]:
    key = _sub_viewers_key(deployment_id, submission_id)
    result: Dict[str, Dict[str, Any]] = {}
    try:
        raw_hash = red.hgetall(key) or {}
        for k_raw, v_raw in raw_hash.items():
            k = _decode_redis_val(k_raw)
            v = _decode_redis_val(v_raw)
            if k and v:
                parsed = json.loads(v)
                if isinstance(parsed, dict):
                    result[k] = parsed
        return result
    except Exception:
        fallback = _redis_get_json(key)
        return fallback if isinstance(fallback, dict) else {}


def serialize_nudge(nudge: SupervisorNudge) -> Dict[str, Any]:
    sender_name = ""
    if nudge.sender:
        sender_name = nudge.sender.display_name or nudge.sender.email
    return {
        "id": nudge.id,
        "severity": nudge.severity or "WARNING",
        "title": nudge.title or "Supervisor Notice",
        "message": nudge.message or "",
        "is_broadcast": bool(nudge.is_broadcast),
        "delivered_to_phone": bool(nudge.delivered_to_phone),
        "sender_name": sender_name or "Admin Supervisor",
        "created": _iso_utc(nudge.created),
        "acknowledged_at": _iso_utc(nudge.acknowledged_at),
    }


def get_pending_nudges_for_user(user_id: int, limit: int = 5) -> List[Dict[str, Any]]:
    rows = (
        SupervisorNudge.query.options(joinedload(SupervisorNudge.sender))
        .filter(
            SupervisorNudge.recipient_id == user_id,
            SupervisorNudge.acknowledged_at.is_(None),
        )
        .order_by(SupervisorNudge.created.asc())
        .limit(limit)
        .all()
    )
    return [serialize_nudge(r) for r in rows]


def record_web_heartbeat(user: models.User, payload: Dict[str, Any]) -> Dict[str, Any]:
    """Store clerk browser presence in Redis, update active-time & collision locks, and return live notices."""
    now_epoch = time.time()
    dep_id = user.deployment_id
    web_key = f"apollo:mon:web:{dep_id}:{user.id}"

    prev = _redis_get_json(web_key)
    prev_hb = float(prev.get("last_heartbeat_ts") or 0) if prev else 0.0
    prev_sub_id = prev.get("submission_id") if prev else None

    try:
        client_idle_sec = max(0, int(payload.get("idle_seconds") or 0))
    except (TypeError, ValueError):
        client_idle_sec = 0

    last_interaction_ts = now_epoch - client_idle_sec
    status, idle_seconds = classify_web_presence(now_epoch, now_epoch, last_interaction_ts)

    # Credit active seconds since previous heartbeat when clerk is actively interacting
    if status == "ACTIVE":
        if prev_hb > 0 and (now_epoch - prev_hb) <= 45:
            delta = max(1, min(30, int(now_epoch - prev_hb)))
        else:
            delta = 10
        _redis_incr_active_seconds(dep_id, user.id, delta)

    page_path = str(payload.get("page_path") or "").strip()[:240]
    page_label = str(payload.get("page_label") or "").strip()[:160]

    submission_id: Optional[int] = None
    raw_sub = payload.get("submission_id")
    if raw_sub not in (None, ""):
        try:
            parsed_sub = int(raw_sub)
            if parsed_sub > 0:
                submission_id = parsed_sub
        except (TypeError, ValueError):
            submission_id = None

    submission_opened_ts: Optional[float] = None
    if submission_id is not None:
        if prev and prev.get("submission_id") == submission_id and prev.get("submission_opened_ts"):
            submission_opened_ts = float(prev["submission_opened_ts"])
        else:
            submission_opened_ts = now_epoch

    if prev_sub_id and prev_sub_id != submission_id:
        _remove_submission_viewer(dep_id, int(prev_sub_id), user.id)

    web_doc = {
        "user_id": user.id,
        "last_heartbeat_ts": now_epoch,
        "last_interaction_ts": last_interaction_ts,
        "status": status,
        "idle_seconds": idle_seconds,
        "page_path": page_path,
        "page_label": page_label,
        "submission_id": submission_id,
        "submission_opened_ts": submission_opened_ts,
    }
    _redis_set_json(web_key, web_doc, WEB_PRESENCE_TTL)

    other_viewers: List[Dict[str, Any]] = []
    if submission_id is not None:
        # Check if this clerk currently has an active phone call on this submission
        phone_doc = _redis_get_json(f"apollo:mon:phone:{dep_id}:{user.id}")
        viewer_state = "viewing"
        if phone_doc and phone_doc.get("phone_call_state") in ("ON_CALL", "DIALING_OUTGOING", "RINGING_INCOMING"):
            viewer_state = "calling"

        _put_submission_viewer(
            dep_id,
            submission_id,
            user.id,
            user.display_name or user.email,
            viewer_state,
            now_epoch,
        )
        raw_viewers = _get_submission_viewers_map(dep_id, submission_id)
        other_viewers = filter_other_submission_viewers(raw_viewers, user.id, now_epoch, SUB_VIEWER_TTL)

    pending_nudges = get_pending_nudges_for_user(user.id)
    return {
        "presence_status": status,
        "other_viewers": other_viewers,
        "pending_nudges": pending_nudges,
    }


def clear_user_live_presence(user: models.User) -> None:
    """Immediately mark clerk offline in Redis and release any open submission collision entry."""
    if not user or getattr(user, "id", None) is None:
        return
    dep_id = user.deployment_id
    web_key = f"apollo:mon:web:{dep_id}:{user.id}"
    prev = _redis_get_json(web_key)
    if prev and prev.get("submission_id"):
        _remove_submission_viewer(dep_id, int(prev["submission_id"]), user.id)
    _redis_delete(web_key)
    _redis_delete(f"apollo:mon:phone:{dep_id}:{user.id}")


def record_phone_telemetry(device: ClerkDevice, payload: Dict[str, Any]) -> Dict[str, Any]:
    """Persist Companion Android App live call state & health telemetry in Redis and ClerkDevice."""
    now_epoch = time.time()
    sanitized = sanitize_phone_telemetry_payload(payload, now_epoch)
    user = device.user
    dep_id = device.deployment_id

    phone_key = f"apollo:mon:phone:{dep_id}:{device.user_id}"
    prev = _redis_get_json(phone_key)
    _redis_set_json(phone_key, sanitized, PHONE_TELEMETRY_TTL)

    # Reflect active phone calls on the submission collision tracker immediately
    active_sub_id = sanitized.get("active_call_submission_id")
    if active_sub_id and user and sanitized["phone_call_state"] in ("ON_CALL", "DIALING_OUTGOING"):
        _put_submission_viewer(
            dep_id,
            int(active_sub_id),
            user.id,
            user.display_name or user.email,
            "calling",
            now_epoch,
        )

    # Throttle DB JSONB writes unless call state / setup flags changed or >45s elapsed
    prev_state = prev.get("phone_call_state") if prev else None
    prev_perm = prev.get("permissions_ok") if prev else None
    prev_folder = prev.get("recordings_folder_ok") if prev else None
    last_db_epoch = _epoch_utc(device.last_seen_at) or 0.0

    state_changed = (
        prev_state != sanitized["phone_call_state"]
        or prev_perm != sanitized["permissions_ok"]
        or prev_folder != sanitized["recordings_folder_ok"]
        or device.last_telemetry is None
    )
    if state_changed or (now_epoch - last_db_epoch) >= 45:
        device.last_seen_at = now_naive_utc()
        device.last_telemetry = sanitized
        db.session.commit()

    return sanitized


def log_clerk_activity(
    user: Optional[models.User],
    action_type: str,
    summary: str,
    submission_id: Optional[int] = None,
    dwell_seconds: Optional[int] = None,
    details: Optional[Dict[str, Any]] = None,
    commit: bool = True,
) -> Optional[ClerkActivityLog]:
    """Safely write a durable ClerkActivityLog row without interrupting caller workflows."""
    if user is None or getattr(user, "id", None) is None or getattr(user, "deployment_id", None) is None:
        return None
    try:
        clean_dwell: Optional[int] = None
        if dwell_seconds is not None:
            try:
                val = int(dwell_seconds)
                if 0 <= val <= 86400:
                    clean_dwell = val
            except (TypeError, ValueError):
                clean_dwell = None

        entry = ClerkActivityLog(
            deployment_id=user.deployment_id,
            user_id=user.id,
            submission_id=submission_id,
            action_type=str(action_type)[:40],
            summary=str(summary)[:255],
            dwell_seconds=clean_dwell,
            details=details or {},
            created=now_naive_utc(),
        )
        db.session.add(entry)
        if commit:
            db.session.commit()
        return entry
    except Exception as exc:
        logger.warning("Could not write ClerkActivityLog (%s): %s", action_type, exc)
        if commit:
            db.session.rollback()
        return None


def parse_client_dwell_seconds(form_or_args: Any) -> Optional[int]:
    """Extract ``client_dwell_seconds`` submitted by submission_edit.html."""
    if not form_or_args:
        return None
    raw = form_or_args.get("client_dwell_seconds")
    if raw in (None, ""):
        return None
    try:
        sec = int(float(raw))
        return max(0, min(86400, sec))
    except (TypeError, ValueError):
        return None


def _resolve_window_cutoff(window_code: str) -> Optional[datetime]:
    now = now_naive_utc()
    code = (window_code or "today").strip().lower()
    if code == "1h":
        return now - timedelta(hours=1)
    if code == "24h":
        return now - timedelta(hours=24)
    if code == "all":
        return None
    # Default: "today" (UTC day start)
    return datetime(now.year, now.month, now.day, 0, 0, 0)


def build_clerk_monitor_snapshot(
    deployment_id: int,
    window: str = "today",
    alert_filter: str = "",
    presence_filter: str = "",
    search_q: str = "",
) -> Dict[str, Any]:
    """Assemble the complete real-time Admin Operations Wallboard dataset."""
    now_dt = now_naive_utc()
    now_epoch = time.time()
    cutoff_dt = _resolve_window_cutoff(window)
    cutoff_15m = now_dt - timedelta(minutes=15)

    users = (
        models.User.query.options(joinedload(models.User.roles))
        .filter_by(deployment_id=deployment_id, active=True)
        .order_by(models.User.email.asc())
        .all()
    )
    user_ids = [u.id for u in users]

    # Active paired devices map (1 active phone per clerk)
    active_devices = (
        ClerkDevice.query.filter(
            ClerkDevice.deployment_id == deployment_id,
            ClerkDevice.is_active.is_(True),
        )
        .order_by(ClerkDevice.paired_at.desc())
        .all()
    )
    device_by_user: Dict[int, ClerkDevice] = {}
    for dev in active_devices:
        if dev.user_id not in device_by_user:
            device_by_user[dev.user_id] = dev

    # Gather live Redis web presence & active submission IDs
    web_by_user: Dict[int, Dict[str, Any]] = {}
    phone_live_by_user: Dict[int, Dict[str, Any]] = {}
    referenced_sub_ids: set[int] = set()

    for uid in user_ids:
        wdoc = _redis_get_json(f"apollo:mon:web:{deployment_id}:{uid}")
        if wdoc:
            web_by_user[uid] = wdoc
            if wdoc.get("submission_id"):
                referenced_sub_ids.add(int(wdoc["submission_id"]))
        pdoc = _redis_get_json(f"apollo:mon:phone:{deployment_id}:{uid}")
        if pdoc:
            phone_live_by_user[uid] = pdoc
            if pdoc.get("active_call_submission_id"):
                referenced_sub_ids.add(int(pdoc["active_call_submission_id"]))

    # Batch-resolve referenced active submissions (zero N+1 queries)
    sub_summary_map: Dict[int, Dict[str, Any]] = {}
    if referenced_sub_ids:
        subs = (
            models.Submission.query.options(
                joinedload(models.Submission.participant),
                joinedload(models.Submission.location),
                joinedload(models.Submission.form),
            )
            .filter(
                models.Submission.deployment_id == deployment_id,
                models.Submission.id.in_(referenced_sub_ids),
            )
            .all()
        )
        for s in subs:
            obs_label = ""
            if s.participant:
                obs_label = f"{s.participant.participant_id} ({s.participant.name or 'Observer'})"
            loc_name = s.location.name if s.location else ""
            form_name = s.form.name if s.form else "Submission"
            sub_summary_map[s.id] = {
                "id": s.id,
                "url": url_for("submissions.submission_edit", submission_id=s.id),
                "form_name": form_name,
                "observer_label": obs_label,
                "location_name": loc_name,
                "short_label": f"#{s.id} · {obs_label or form_name}",
            }

    # Aggregate ClerkActivityLog metrics in window
    act_query = db.session.query(
        ClerkActivityLog.user_id.label("user_id"),
        func.sum(
            case((ClerkActivityLog.action_type == "SUBMISSION_VERIFIED", 1), else_=0)
        ).label("verified_count"),
        func.sum(
            case(
                (
                    ClerkActivityLog.action_type.in_(
                        ["SUBMISSION_EDITED", "SUBMISSION_VERIFIED", "SUBMISSION_QUARANTINED", "MASTER_EDITED"]
                    ),
                    1,
                ),
                else_=0,
            )
        ).label("submissions_touched"),
        func.sum(
            case((ClerkActivityLog.action_type == "SUBMISSION_QUARANTINED", 1), else_=0)
        ).label("quarantined_count"),
        func.sum(
            case((ClerkActivityLog.action_type == "COMMENT_ADDED", 1), else_=0)
        ).label("comments_count"),
        func.sum(
            case(
                (
                    sa.and_(
                        ClerkActivityLog.action_type == "SUBMISSION_VERIFIED",
                        ClerkActivityLog.dwell_seconds.isnot(None),
                        ClerkActivityLog.dwell_seconds < RUBBER_STAMP_DWELL_SECONDS,
                    ),
                    1,
                ),
                else_=0,
            )
        ).label("fast_verifications"),
        func.avg(ClerkActivityLog.dwell_seconds).label("avg_dwell"),
        func.max(ClerkActivityLog.created).label("last_activity_at"),
    ).filter(ClerkActivityLog.deployment_id == deployment_id)

    if cutoff_dt is not None:
        act_query = act_query.filter(ClerkActivityLog.created >= cutoff_dt)

    act_stats_by_user: Dict[int, Dict[str, Any]] = {}
    for row in act_query.group_by(ClerkActivityLog.user_id).all():
        act_stats_by_user[row.user_id] = {
            "verified_count": int(row.verified_count or 0),
            "submissions_touched": int(row.submissions_touched or 0),
            "quarantined_count": int(row.quarantined_count or 0),
            "comments_count": int(row.comments_count or 0),
            "fast_verifications": int(row.fast_verifications or 0),
            "avg_dwell_seconds": int(round(float(row.avg_dwell))) if row.avg_dwell is not None else None,
            "last_activity_at": row.last_activity_at,
        }

    # Recent 15-minute edits count for WORKING_UNPAIRED detection
    recent_edits_rows = (
        db.session.query(
            ClerkActivityLog.user_id,
            func.count(ClerkActivityLog.id),
        )
        .filter(
            ClerkActivityLog.deployment_id == deployment_id,
            ClerkActivityLog.created >= cutoff_15m,
            ClerkActivityLog.action_type.in_(
                ["SUBMISSION_EDITED", "SUBMISSION_VERIFIED", "SUBMISSION_QUARANTINED", "MASTER_EDITED"]
            ),
        )
        .group_by(ClerkActivityLog.user_id)
        .all()
    )
    recent_edits_15m_map = {uid: int(cnt or 0) for uid, cnt in recent_edits_rows}

    # Aggregate ContactHistory call metrics in window
    effective_call_ts = func.coalesce(models.ContactHistory.started_at, models.ContactHistory.created)
    has_audio_cond = sa.and_(
        models.ContactHistory.audio_file_path.isnot(None),
        models.ContactHistory.audio_file_path != "",
    )
    call_query = (
        db.session.query(
            models.ContactHistory.user_id.label("user_id"),
            func.count(models.ContactHistory.id).label("total_calls"),
            func.sum(
                case((models.ContactHistory.call_direction != "INCOMING", 1), else_=0)
            ).label("outgoing_calls"),
            func.sum(
                case(
                    (
                        sa.and_(
                            models.ContactHistory.call_direction == "INCOMING",
                            models.ContactHistory.status == "COMPLETED",
                        ),
                        1,
                    ),
                    else_=0,
                )
            ).label("incoming_answered"),
            func.sum(
                case(
                    (
                        sa.and_(
                            models.ContactHistory.call_direction == "INCOMING",
                            models.ContactHistory.status == "MISSED",
                        ),
                        1,
                    ),
                    else_=0,
                )
            ).label("missed_incoming"),
            func.sum(
                case((models.ContactHistory.status == "COMPLETED", 1), else_=0)
            ).label("completed_calls"),
            func.sum(case((has_audio_cond, 1), else_=0)).label("recorded_calls"),
            func.sum(
                case(
                    (
                        sa.and_(
                            models.ContactHistory.status == "COMPLETED",
                            func.coalesce(models.ContactHistory.duration_seconds, 0)
                            >= MISSING_AUDIO_MIN_DURATION_SECONDS,
                            ~has_audio_cond,
                        ),
                        1,
                    ),
                    else_=0,
                )
            ).label("missing_audio_over_15s"),
            func.sum(
                case(
                    (
                        sa.and_(
                            models.ContactHistory.status == "COMPLETED",
                            func.coalesce(models.ContactHistory.duration_seconds, 0) > 0,
                            func.coalesce(models.ContactHistory.duration_seconds, 0) < SHORT_CALL_ALERT_SECONDS,
                        ),
                        1,
                    ),
                    else_=0,
                )
            ).label("short_completed_calls"),
            func.coalesce(func.sum(models.ContactHistory.duration_seconds), 0).label("talk_seconds"),
            func.max(effective_call_ts).label("last_call_at"),
        )
        .join(models.User, models.ContactHistory.user_id == models.User.id)
        .filter(
            models.User.deployment_id == deployment_id,
            models.ContactHistory.status.isnot(None),
        )
    )
    if cutoff_dt is not None:
        call_query = call_query.filter(effective_call_ts >= cutoff_dt)

    call_stats_by_user: Dict[int, Dict[str, Any]] = {}
    for row in call_query.group_by(models.ContactHistory.user_id).all():
        completed = int(row.completed_calls or 0)
        talk_sec = int(row.talk_seconds or 0)
        recorded = int(row.recorded_calls or 0)
        call_stats_by_user[row.user_id] = {
            "total_calls": int(row.total_calls or 0),
            "outgoing_calls": int(row.outgoing_calls or 0),
            "incoming_answered": int(row.incoming_answered or 0),
            "missed_incoming": int(row.missed_incoming or 0),
            "completed_calls": completed,
            "recorded_calls": recorded,
            "missing_audio_over_15s": int(row.missing_audio_over_15s or 0),
            "short_completed_calls": int(row.short_completed_calls or 0),
            "talk_seconds": talk_sec,
            "formatted_talk_time": format_duration(talk_sec) if talk_sec > 0 else "00m 00s",
            "avg_call_seconds": (talk_sec // completed) if completed > 0 else 0,
            "recording_rate_pct": int(round((recorded * 100.0) / completed)) if completed > 0 else 100,
            "last_call_at": row.last_call_at,
        }

    # Recent calls per user (last 6 calls today/24h) for consecutive missed-call & last-3-audio streaks
    streak_cutoff = now_dt - timedelta(hours=24)
    recent_calls = (
        db.session.query(
            models.ContactHistory.user_id,
            models.ContactHistory.call_direction,
            models.ContactHistory.status,
            models.ContactHistory.audio_file_path,
        )
        .join(models.User, models.ContactHistory.user_id == models.User.id)
        .filter(
            models.User.deployment_id == deployment_id,
            models.ContactHistory.status.isnot(None),
            effective_call_ts >= streak_cutoff,
        )
        .order_by(effective_call_ts.desc(), models.ContactHistory.id.desc())
        .limit(400)
        .all()
    )
    incoming_statuses_by_user: Dict[int, List[str]] = {}
    completed_audio_by_user: Dict[int, List[bool]] = {}
    for rc in recent_calls:
        uid = rc.user_id
        if uid is None:
            continue
        if rc.call_direction == "INCOMING":
            lst = incoming_statuses_by_user.setdefault(uid, [])
            if len(lst) < 5:
                lst.append(rc.status or "")
        if rc.status == "COMPLETED":
            alst = completed_audio_by_user.setdefault(uid, [])
            if len(alst) < 3:
                alst.append(bool(rc.audio_file_path))

    # Pending nudges count per clerk
    pending_nudge_counts = dict(
        db.session.query(SupervisorNudge.recipient_id, func.count(SupervisorNudge.id))
        .filter(
            SupervisorNudge.deployment_id == deployment_id,
            SupervisorNudge.acknowledged_at.is_(None),
        )
        .group_by(SupervisorNudge.recipient_id)
        .all()
    )

    clerk_rows: List[Dict[str, Any]] = []
    alert_counts: Dict[str, int] = {
        "HIGH_MISSED_CALLS": 0,
        "MISSING_CALL_AUDIO": 0,
        "RUBBER_STAMPING": 0,
        "WORKING_UNPAIRED": 0,
        "PHONE_HEALTH_ISSUE": 0,
        "EXTENDED_IDLE": 0,
    }

    kpi_online = 0
    kpi_active = 0
    kpi_idle = 0
    kpi_on_call = 0
    kpi_paired_ready = 0
    kpi_verified_total = 0
    kpi_calls_total = 0
    kpi_missed_total = 0
    kpi_alerts_clerks = 0

    clean_search = (search_q or "").strip().lower()
    clean_alert_filter = (alert_filter or "").strip().upper()
    clean_presence_filter = (presence_filter or "").strip().upper()

    for u in users:
        wdoc = web_by_user.get(u.id)
        web_status, idle_seconds = classify_web_presence(
            now_epoch,
            wdoc.get("last_heartbeat_ts") if wdoc else None,
            wdoc.get("last_interaction_ts") if wdoc else None,
        )

        dev = device_by_user.get(u.id)
        is_paired = dev is not None
        live_phone = phone_live_by_user.get(u.id)
        fallback_phone = (dev.last_telemetry if (dev and isinstance(dev.last_telemetry, dict)) else None)
        phone_telemetry = live_phone or fallback_phone or {}

        phone_last_seen_ts: Optional[float] = None
        if live_phone and live_phone.get("updated_ts"):
            phone_last_seen_ts = float(live_phone["updated_ts"])
        elif dev and dev.last_seen_at:
            phone_last_seen_ts = _epoch_utc(dev.last_seen_at)

        phone_online = bool(
            is_paired and phone_last_seen_ts and (now_epoch - phone_last_seen_ts) <= PHONE_TELEMETRY_TTL
        )
        phone_call_state = (
            phone_telemetry.get("phone_call_state", "READY") if phone_online else ("OFFLINE" if is_paired else "UNPAIRED")
        )

        active_call_elapsed_sec = 0
        if phone_online and phone_call_state in ("ON_CALL", "DIALING_OUTGOING", "RINGING_INCOMING"):
            started_ts = phone_telemetry.get("active_call_started_ts") or phone_last_seen_ts or now_epoch
            active_call_elapsed_sec = max(0, int(now_epoch - float(started_ts)))

        # Active screen / submission details
        active_sub_info = None
        sub_dwell_sec = 0
        if web_status != "OFFLINE" and wdoc:
            sid = wdoc.get("submission_id")
            if sid and int(sid) in sub_summary_map:
                active_sub_info = sub_summary_map[int(sid)]
            elif sid:
                active_sub_info = {
                    "id": int(sid),
                    "url": url_for("submissions.submission_edit", submission_id=int(sid)),
                    "short_label": f"Submission #{sid}",
                    "form_name": "",
                    "observer_label": "",
                    "location_name": "",
                }
            if wdoc.get("submission_opened_ts"):
                sub_dwell_sec = max(0, int(now_epoch - float(wdoc["submission_opened_ts"])))

        act_st = act_stats_by_user.get(u.id, {})
        call_st = call_stats_by_user.get(u.id, {})

        # Consecutive missed incoming calls count
        consec_missed = 0
        for st in incoming_statuses_by_user.get(u.id, []):
            if st == "MISSED":
                consec_missed += 1
            else:
                break

        active_sec_today = get_daily_active_seconds(deployment_id, u.id)

        # Latest action timestamp across activity log, calls, and login
        candidate_dates = [
            dt
            for dt in (
                act_st.get("last_activity_at"),
                call_st.get("last_call_at"),
                to_naive_utc(u.current_login_at),
            )
            if dt is not None
        ]
        last_action_dt = max(candidate_dates) if candidate_dates else None
        last_action_ago_sec = max(0, int((now_dt - last_action_dt).total_seconds())) if last_action_dt else None

        rule_input = {
            "web_status": web_status,
            "idle_seconds": idle_seconds,
            "is_paired": is_paired,
            "phone_telemetry": phone_telemetry,
            "phone_last_seen_ts": phone_last_seen_ts,
            "consecutive_missed_calls": consec_missed,
            "missed_incoming_calls": call_st.get("missed_incoming", 0),
            "missing_audio_over_15s": call_st.get("missing_audio_over_15s", 0),
            "last_3_completed_has_audio": completed_audio_by_user.get(u.id, []),
            "fast_verifications_under_10s": act_st.get("fast_verifications", 0),
            "short_completed_calls_under_8s": call_st.get("short_completed_calls", 0),
            "recent_edits_15m": recent_edits_15m_map.get(u.id, 0),
        }
        anomalies = evaluate_clerk_anomalies(rule_input, now_epoch)

        # Update deployment-wide KPI counters before view filtering
        if web_status in ("ACTIVE", "IDLE"):
            kpi_online += 1
        if web_status == "ACTIVE":
            kpi_active += 1
        elif web_status == "IDLE":
            kpi_idle += 1
        if phone_call_state in ("ON_CALL", "DIALING_OUTGOING", "RINGING_INCOMING"):
            kpi_on_call += 1
        if is_paired and phone_online:
            kpi_paired_ready += 1

        kpi_verified_total += int(act_st.get("verified_count", 0))
        kpi_calls_total += int(call_st.get("total_calls", 0))
        kpi_missed_total += int(call_st.get("missed_incoming", 0))
        if anomalies:
            kpi_alerts_clerks += 1
            for al in anomalies:
                if al["code"] in alert_counts:
                    alert_counts[al["code"]] += 1

        # Apply search / alert / presence filters for table rows
        role_names = [r.name for r in (u.roles or [])]
        if clean_search:
            haystack = " ".join(
                [
                    u.display_name or "",
                    u.email or "",
                    u.username or "",
                    dev.device_name if dev else "",
                    active_sub_info["short_label"] if active_sub_info else "",
                ]
            ).lower()
            if clean_search not in haystack:
                continue

        if clean_alert_filter:
            if clean_alert_filter == "ANY":
                if not anomalies:
                    continue
            elif not any(a["code"] == clean_alert_filter for a in anomalies):
                continue

        if clean_presence_filter:
            if clean_presence_filter == "ONLINE" and web_status == "OFFLINE":
                continue
            elif clean_presence_filter == "ON_CALL" and phone_call_state not in (
                "ON_CALL",
                "DIALING_OUTGOING",
                "RINGING_INCOMING",
            ):
                continue
            elif clean_presence_filter in ("ACTIVE", "IDLE", "OFFLINE") and web_status != clean_presence_filter:
                continue

        clerk_rows.append(
            {
                "user_id": u.id,
                "display_name": u.display_name or u.username or u.email,
                "email": u.email,
                "username": u.username or "",
                "roles": role_names,
                "is_admin": "admin" in role_names,
                "web_status": web_status,
                "idle_seconds": idle_seconds,
                "idle_minutes": idle_seconds // 60,
                "page_label": (wdoc.get("page_label") or wdoc.get("page_path") or "") if (wdoc and web_status != "OFFLINE") else "",
                "page_path": (wdoc.get("page_path") or "") if (wdoc and web_status != "OFFLINE") else "",
                "active_submission": active_sub_info,
                "submission_dwell_formatted": format_duration(sub_dwell_sec) if active_sub_info else "",
                "active_work_today": format_active_work_duration(active_sec_today),
                "active_seconds_today": active_sec_today,
                "is_paired": is_paired,
                "device_id": dev.id if dev else None,
                "device_name": dev.device_name if dev else "",
                "has_fcm_token": bool(dev and dev.fcm_token),
                "phone_online": phone_online,
                "phone_call_state": phone_call_state,
                "active_call_phone": phone_telemetry.get("active_call_phone") if phone_online else None,
                "active_call_direction": phone_telemetry.get("active_call_direction") if phone_online else None,
                "active_call_elapsed": format_duration(active_call_elapsed_sec) if active_call_elapsed_sec > 0 else "00m 00s",
                "battery_percent": phone_telemetry.get("battery_percent"),
                "is_charging": bool(phone_telemetry.get("is_charging", False)),
                "network_type": phone_telemetry.get("network_type") or "",
                "pending_upload_count": int(phone_telemetry.get("pending_upload_count") or 0),
                "permissions_ok": phone_telemetry.get("permissions_ok", True),
                "missing_permissions": phone_telemetry.get("missing_permissions") or [],
                "recordings_folder_ok": phone_telemetry.get("recordings_folder_ok", True),
                "recordings_folder_name": phone_telemetry.get("recordings_folder_name") or "",
                "phone_last_seen_iso": _iso_utc(dev.last_seen_at) if dev else None,
                "verified_count": int(act_st.get("verified_count", 0)),
                "submissions_touched": int(act_st.get("submissions_touched", 0)),
                "quarantined_count": int(act_st.get("quarantined_count", 0)),
                "comments_count": int(act_st.get("comments_count", 0)),
                "avg_dwell_seconds": act_st.get("avg_dwell_seconds"),
                "total_calls": int(call_st.get("total_calls", 0)),
                "outgoing_calls": int(call_st.get("outgoing_calls", 0)),
                "incoming_answered": int(call_st.get("incoming_answered", 0)),
                "missed_incoming": int(call_st.get("missed_incoming", 0)),
                "completed_calls": int(call_st.get("completed_calls", 0)),
                "recorded_calls": int(call_st.get("recorded_calls", 0)),
                "recording_rate_pct": int(call_st.get("recording_rate_pct", 100)),
                "formatted_talk_time": call_st.get("formatted_talk_time", "00m 00s"),
                "last_action_iso": _iso_utc(last_action_dt),
                "last_action_ago_sec": last_action_ago_sec,
                "pending_nudges_count": int(pending_nudge_counts.get(u.id, 0)),
                "anomalies": anomalies,
            }
        )

    # Sort priority: On Call first -> Active -> Idle -> Paired Offline -> Unpaired Offline
    def _row_sort_key(row: Dict[str, Any]):
        call_rank = 0 if row["phone_call_state"] in ("ON_CALL", "RINGING_INCOMING", "DIALING_OUTGOING") else 1
        pres_rank = {"ACTIVE": 0, "IDLE": 1, "OFFLINE": 2}.get(row["web_status"], 3)
        alert_rank = 0 if row["anomalies"] else 1
        pair_rank = 0 if row["is_paired"] else 1
        return (call_rank, pres_rank, alert_rank, pair_rank, row["display_name"].lower())

    clerk_rows.sort(key=_row_sort_key)

    return {
        "generated_at": _iso_utc(now_dt),
        "window": window,
        "kpis": {
            "total_clerks": len(users),
            "online_clerks": kpi_online,
            "active_clerks": kpi_active,
            "idle_clerks": kpi_idle,
            "on_call_now": kpi_on_call,
            "paired_phones_ready": kpi_paired_ready,
            "verified_in_window": kpi_verified_total,
            "calls_in_window": kpi_calls_total,
            "missed_calls_in_window": kpi_missed_total,
            "clerks_with_alerts": kpi_alerts_clerks,
        },
        "alert_counts": alert_counts,
        "clerks": clerk_rows,
    }


def build_clerk_timeline(deployment_id: int, clerk_user_id: int, limit: int = 60) -> Optional[Dict[str, Any]]:
    """Build chronological Click-to-Inspect timeline merging edits, logins, nudges, and playable calls."""
    clerk = models.User.query.filter_by(id=clerk_user_id, deployment_id=deployment_id).first()
    if not clerk:
        return None

    dev = (
        ClerkDevice.query.filter_by(deployment_id=deployment_id, user_id=clerk.id, is_active=True)
        .order_by(ClerkDevice.paired_at.desc())
        .first()
    )
    live_phone = _redis_get_json(f"apollo:mon:phone:{deployment_id}:{clerk.id}")
    phone_telemetry = live_phone or (dev.last_telemetry if (dev and isinstance(dev.last_telemetry, dict)) else {}) or {}

    activities = (
        ClerkActivityLog.query.filter_by(deployment_id=deployment_id, user_id=clerk.id)
        .order_by(ClerkActivityLog.created.desc())
        .limit(limit)
        .all()
    )

    effective_ts = func.coalesce(models.ContactHistory.started_at, models.ContactHistory.created)
    calls = (
        models.ContactHistory.query.options(joinedload(models.ContactHistory.participant))
        .filter(
            models.ContactHistory.user_id == clerk.id,
            models.ContactHistory.status.isnot(None),
        )
        .order_by(effective_ts.desc(), models.ContactHistory.id.desc())
        .limit(limit)
        .all()
    )

    nudges = (
        SupervisorNudge.query.options(joinedload(SupervisorNudge.sender))
        .filter_by(deployment_id=deployment_id, recipient_id=clerk.id)
        .order_by(SupervisorNudge.created.desc())
        .limit(20)
        .all()
    )

    events: List[Dict[str, Any]] = []

    for act in activities:
        sub_url = (
            url_for("submissions.submission_edit", submission_id=act.submission_id)
            if act.submission_id
            else None
        )
        events.append(
            {
                "kind": "ACTIVITY",
                "action_type": act.action_type,
                "timestamp": _iso_utc(act.created),
                "sort_ts": _epoch_utc(act.created) or 0.0,
                "summary": act.summary,
                "submission_id": act.submission_id,
                "submission_url": sub_url,
                "dwell_seconds": act.dwell_seconds,
            }
        )

    for c in calls:
        ts = c.effective_timestamp
        sub_url = (
            url_for("submissions.submission_edit", submission_id=c.submission_id)
            if c.submission_id
            else None
        )
        audio_url = url_for("calls.stream_call_audio", call_id=c.id) if c.has_audio else None
        download_url = url_for("calls.stream_call_audio", call_id=c.id, download=1) if c.has_audio else None
        dir_label = "Incoming" if c.resolved_direction == "INCOMING" else "Outgoing"
        obs_name = c.resolved_observer_name or ("Unmatched Caller" if c.resolved_direction == "INCOMING" else "Observer")
        events.append(
            {
                "kind": "CALL",
                "call_id": c.id,
                "call_direction": c.resolved_direction,
                "status": c.status,
                "timestamp": _iso_utc(ts),
                "sort_ts": _epoch_utc(ts) or 0.0,
                "summary": f"{dir_label} Call ({c.status}) — {obs_name} {c.resolved_phone_number}",
                "phone_number": c.resolved_phone_number,
                "observer_name": obs_name,
                "is_matched_observer": bool(c.participant_id),
                "duration_formatted": format_duration(c.duration_seconds),
                "submission_id": c.submission_id,
                "submission_url": sub_url,
                "has_audio": c.has_audio,
                "audio_url": audio_url,
                "download_url": download_url,
            }
        )

    for n in nudges:
        sender_label = (n.sender.display_name or n.sender.email) if n.sender else "Admin"
        events.append(
            {
                "kind": "NUDGE",
                "nudge_id": n.id,
                "severity": n.severity,
                "timestamp": _iso_utc(n.created),
                "sort_ts": _epoch_utc(n.created) or 0.0,
                "summary": f"Supervisor Nudge from {sender_label}: {n.title}",
                "message": n.message,
                "acknowledged_at": _iso_utc(n.acknowledged_at),
            }
        )

    events.sort(key=lambda item: item["sort_ts"], reverse=True)

    return {
        "clerk": {
            "id": clerk.id,
            "display_name": clerk.display_name or clerk.email,
            "email": clerk.email,
            "active_work_today": format_active_work_duration(get_daily_active_seconds(deployment_id, clerk.id)),
        },
        "device": {
            "is_paired": dev is not None,
            "device_id": dev.id if dev else None,
            "device_name": dev.device_name if dev else None,
            "last_seen_at": _iso_utc(dev.last_seen_at) if dev else None,
            "telemetry": phone_telemetry,
        },
        "events": events[:limit],
    }


def send_supervisor_nudges(
    sender: models.User,
    deployment_id: int,
    target_users: Iterable[models.User],
    title: str,
    message: str,
    severity: str = "WARNING",
    is_broadcast: bool = False,
    send_to_phone: bool = True,
) -> Dict[str, int]:
    """Persist SupervisorNudge rows for target clerks and push optional FCM alerts to their paired phones."""
    clean_severity = severity.strip().upper() if severity else "WARNING"
    if clean_severity not in VALID_NUDGE_SEVERITIES:
        clean_severity = "WARNING"

    clean_title = (title or "Supervisor Notice").strip()[:120] or "Supervisor Notice"
    clean_message = (message or "").strip()[:1000]
    if not clean_message:
        return {"created": 0, "phone_pushed": 0}

    recipients = list(target_users)
    if not recipients:
        return {"created": 0, "phone_pushed": 0}

    recipient_ids = [u.id for u in recipients]
    active_devices = (
        ClerkDevice.query.filter(
            ClerkDevice.deployment_id == deployment_id,
            ClerkDevice.user_id.in_(recipient_ids),
            ClerkDevice.is_active.is_(True),
        ).all()
        if send_to_phone
        else []
    )
    fcm_by_user = {d.user_id: d.fcm_token.strip() for d in active_devices if d.fcm_token and d.fcm_token.strip()}

    created_rows: List[tuple[SupervisorNudge, Optional[str]]] = []
    now_dt = now_naive_utc()
    for u in recipients:
        fcm_tok = fcm_by_user.get(u.id) if send_to_phone else None
        nudge = SupervisorNudge(
            deployment_id=deployment_id,
            sender_id=sender.id,
            recipient_id=u.id,
            severity=clean_severity,
            title=clean_title,
            message=clean_message,
            is_broadcast=is_broadcast,
            delivered_to_phone=False,
            created=now_dt,
        )
        db.session.add(nudge)
        created_rows.append((nudge, fcm_tok))

    db.session.commit()

    phone_pushed = 0
    sender_label = sender.display_name or sender.email or "Supervisor"
    ts_iso = _iso_utc(now_dt) or ""

    for nudge, fcm_tok in created_rows:
        if not fcm_tok:
            continue
        try:
            send_call_fcm_push(
                fcm_tok,
                {
                    "action": "SUPERVISOR_NUDGE",
                    "type": "SUPERVISOR_NUDGE",
                    "nudge_id": str(nudge.id),
                    "severity": clean_severity,
                    "title": clean_title,
                    "message": clean_message,
                    "sender_name": sender_label,
                    "timestamp": ts_iso,
                },
                current_app.config,
            )
            nudge.delivered_to_phone = True
            phone_pushed += 1
        except Exception as exc:
            logger.info("Could not deliver SUPERVISOR_NUDGE FCM push to user %s: %s", nudge.recipient_id, exc)

    if phone_pushed > 0:
        db.session.commit()

    return {"created": len(created_rows), "phone_pushed": phone_pushed}
