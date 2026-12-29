# -*- coding: utf-8 -*-
"""Real-time Redis presence/telemetry store, clerk activity logger, and Admin wallboard aggregator."""

from __future__ import annotations

import json
import logging
import time
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Iterable, List, Optional, Tuple

import sqlalchemy as sa
from flask import current_app, has_app_context, url_for
from sqlalchemy import case, func
from sqlalchemy.orm import joinedload

from apollo import models
from apollo.calls.fcm import send_call_fcm_push
from apollo.calls.helpers import format_duration, trailing_phone_key
from apollo.calls.models import (
    ClerkActivityLog,
    ClerkDevice,
    SupervisorNudge,
    now_naive_utc,
    to_naive_utc,
)
from apollo.calls.monitoring_rules import (
    DEFAULT_MONITOR_TIMEZONE,
    MAX_TRACKED_TABS_PER_CLERK,
    MISSING_AUDIO_MIN_DURATION_SECONDS,
    RUBBER_STAMP_DWELL_SECONDS,
    SHORT_CALL_ALERT_SECONDS,
    VALID_NUDGE_SEVERITIES,
    WEB_HEARTBEAT_OFFLINE_SECONDS,
    compute_local_day_start_naive_utc,
    evaluate_clerk_anomalies,
    filter_other_submission_viewers,
    format_active_work_duration,
    merge_clerk_tabs,
    sanitize_phone_telemetry_payload,
    sanitize_tab_descriptor,
)
from apollo.core import db, red

logger = logging.getLogger(__name__)

# Process-local fallback cache used only if Redis is momentarily unavailable
_LOCAL_MEM_FALLBACK: Dict[str, tuple[float, str]] = {}

WEB_PRESENCE_TTL = 75
SUB_VIEWER_TTL = 55
PHONE_TELEMETRY_TTL = 180
ACTIVE_SEC_TTL = 48 * 3600
VALID_SUB_CACHE_TTL = 300
LIVE_OBSERVER_PHONE_CACHE_TTL = 300
NUDGE_FLAG_TTL = 15 * 60
WALLBOARD_SNAPSHOT_CACHE_TTL = 8
SQL_AGG_CACHE_TTL = 30
HEARTBEAT_MIN_INTERVAL_SECONDS = 6


def _iso_utc(dt: Optional[datetime]) -> Optional[str]:
    naive = to_naive_utc(dt)
    return f"{naive.isoformat()}Z" if naive is not None else None


def _epoch_utc(dt: Optional[datetime]) -> Optional[float]:
    naive = to_naive_utc(dt)
    if naive is None:
        return None
    return naive.replace(tzinfo=timezone.utc).timestamp()


def _configured_monitor_tz() -> str:
    if has_app_context():
        cfg_tz = (current_app.config.get("TIMEZONE") or "").strip()
        if cfg_tz and cfg_tz.upper() != "UTC":
            return cfg_tz
    return DEFAULT_MONITOR_TIMEZONE


def _current_local_day_info(now_dt: Optional[datetime] = None) -> Tuple[datetime, str]:
    base_now = now_dt or now_naive_utc()
    return compute_local_day_start_naive_utc(base_now, _configured_monitor_tz())


def _decode_redis_val(raw: Any) -> Optional[str]:
    if raw is None:
        return None
    if isinstance(raw, bytes):
        return raw.decode("utf-8", errors="replace")
    return str(raw)


def _redis_set_str(key: str, val: str, ttl_seconds: int) -> None:
    try:
        red.setex(key, ttl_seconds, val)
    except Exception:
        _LOCAL_MEM_FALLBACK[key] = (time.time() + ttl_seconds, val)


def _redis_get_str(key: str) -> Optional[str]:
    try:
        return _decode_redis_val(red.get(key))
    except Exception:
        entry = _LOCAL_MEM_FALLBACK.get(key)
        if entry and entry[0] > time.time():
            return entry[1]
        return None


def _redis_set_json(key: str, data: Dict[str, Any], ttl_seconds: int) -> None:
    encoded = json.dumps(data, separators=(",", ":"))
    _redis_set_str(key, encoded, ttl_seconds)


def _redis_get_json(key: str) -> Optional[Dict[str, Any]]:
    raw_text = _redis_get_str(key)
    if not raw_text:
        return None
    try:
        parsed = json.loads(raw_text)
        return parsed if isinstance(parsed, dict) else None
    except Exception:
        return None


def _redis_mget_strings(keys: List[str]) -> List[Optional[str]]:
    if not keys:
        return []
    try:
        raw_list = red.mget(keys)
        return [_decode_redis_val(item) for item in raw_list]
    except Exception:
        now = time.time()
        out: List[Optional[str]] = []
        for k in keys:
            entry = _LOCAL_MEM_FALLBACK.get(k)
            out.append(entry[1] if (entry and entry[0] > now) else None)
        return out


def _redis_delete(*keys: str) -> None:
    for k in keys:
        _LOCAL_MEM_FALLBACK.pop(k, None)
    if keys:
        try:
            red.delete(*keys)
        except Exception:
            pass


def invalidate_wallboard_cache(deployment_id: int) -> None:
    """Clear short-lived wallboard & SQL aggregate caches so fresh verifications/nudges show immediately."""
    keys = [
        f"apollo:mon:wallboard:{deployment_id}:{w}"
        for w in ("1h", "today", "24h", "all")
    ] + [
        f"apollo:mon:sql_agg:{deployment_id}:{w}"
        for w in ("1h", "today", "24h", "all")
    ]
    _redis_delete(*keys)


def _active_sec_key(deployment_id: int, day_key: str, user_id: int) -> str:
    return f"apollo:mon:active_sec:{deployment_id}:{day_key}:{user_id}"


def _redis_incr_active_seconds(deployment_id: int, user_id: int, delta_seconds: int) -> int:
    _, day_key = _current_local_day_info()
    key = _active_sec_key(deployment_id, day_key, user_id)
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
    _, day_key = _current_local_day_info()
    raw = _redis_get_str(_active_sec_key(deployment_id, day_key, user_id))
    if not raw:
        return 0
    try:
        return max(0, int(raw))
    except ValueError:
        return 0


def _tabs_hash_key(deployment_id: int, user_id: int) -> str:
    return f"apollo:mon:tabs:{deployment_id}:{user_id}"


def _tabs_meta_key(deployment_id: int, user_id: int) -> str:
    return f"apollo:mon:tabs_meta:{deployment_id}:{user_id}"


def _save_clerk_tabs_map(
    deployment_id: int,
    user_id: int,
    tabs_to_upsert: List[Dict[str, Any]],
    replace_all: bool,
    now_epoch: float,
) -> Dict[str, Dict[str, Any]]:
    key = _tabs_hash_key(deployment_id, user_id)
    existing = _load_clerk_tabs_map(deployment_id, user_id)

    merged: Dict[str, Dict[str, Any]] = {} if replace_all else {}
    if not replace_all:
        for tid, tdoc in existing.items():
            if (now_epoch - float(tdoc.get("updated_ts") or 0)) <= WEB_HEARTBEAT_OFFLINE_SECONDS:
                merged[tid] = tdoc

    for tab in tabs_to_upsert[:MAX_TRACKED_TABS_PER_CLERK]:
        tid = str(tab["tab_id"])
        # Preserve original opened_ts if tab stayed on the same submission/path
        prev_tab = existing.get(tid)
        if (
            prev_tab
            and prev_tab.get("page_kind") == tab.get("page_kind")
            and prev_tab.get("submission_id") == tab.get("submission_id")
            and prev_tab.get("page_path") == tab.get("page_path")
            and prev_tab.get("opened_ts")
        ):
            tab["opened_ts"] = prev_tab["opened_ts"]
        merged[tid] = tab

    try:
        pipe = red.pipeline()
        pipe.delete(key)
        if merged:
            mapping = {tid: json.dumps(doc, separators=(",", ":")) for tid, doc in merged.items()}
            pipe.hset(key, mapping=mapping)
            pipe.expire(key, WEB_PRESENCE_TTL)
        pipe.execute()
    except Exception:
        _LOCAL_MEM_FALLBACK[key] = (time.time() + WEB_PRESENCE_TTL, json.dumps(merged, separators=(",", ":")))

    return merged


def _load_clerk_tabs_map(deployment_id: int, user_id: int) -> Dict[str, Dict[str, Any]]:
    key = _tabs_hash_key(deployment_id, user_id)
    out: Dict[str, Dict[str, Any]] = {}
    try:
        raw_hash = red.hgetall(key) or {}
        for k_raw, v_raw in raw_hash.items():
            k = _decode_redis_val(k_raw)
            v = _decode_redis_val(v_raw)
            if k and v:
                parsed = json.loads(v)
                if isinstance(parsed, dict):
                    out[k] = parsed
        return out
    except Exception:
        fallback = _redis_get_json(key)
        return fallback if isinstance(fallback, dict) else {}


def _batch_load_all_clerk_tabs(deployment_id: int, user_ids: List[int]) -> Dict[int, Dict[str, Dict[str, Any]]]:
    if not user_ids:
        return {}
    result: Dict[int, Dict[str, Dict[str, Any]]] = {}
    try:
        pipe = red.pipeline()
        for uid in user_ids:
            pipe.hgetall(_tabs_hash_key(deployment_id, uid))
        responses = pipe.execute()
        for uid, raw_hash in zip(user_ids, responses):
            if not raw_hash:
                continue
            tmap: Dict[str, Dict[str, Any]] = {}
            for k_raw, v_raw in raw_hash.items():
                k = _decode_redis_val(k_raw)
                v = _decode_redis_val(v_raw)
                if k and v:
                    parsed = json.loads(v)
                    if isinstance(parsed, dict):
                        tmap[k] = parsed
            if tmap:
                result[uid] = tmap
        return result
    except Exception:
        for uid in user_ids:
            tmap = _load_clerk_tabs_map(deployment_id, uid)
            if tmap:
                result[uid] = tmap
        return result


def _filter_valid_deployment_submission_ids(deployment_id: int, sub_ids: List[int]) -> set[int]:
    """Validate submission IDs against deployment using a 5-minute Redis existence cache."""
    unique_ids = sorted({int(s) for s in sub_ids if s and int(s) > 0})
    if not unique_ids:
        return set()

    cache_keys = [f"apollo:mon:valid_sub:{deployment_id}:{sid}" for sid in unique_ids]
    cached_vals = _redis_mget_strings(cache_keys)

    valid: set[int] = set()
    missing_lookup: List[int] = []
    for sid, cval in zip(unique_ids, cached_vals):
        if cval == "1":
            valid.add(sid)
        elif cval == "0":
            continue
        else:
            missing_lookup.append(sid)

    if missing_lookup:
        found_rows = (
            db.session.query(models.Submission.id)
            .filter(
                models.Submission.deployment_id == deployment_id,
                models.Submission.id.in_(missing_lookup),
            )
            .all()
        )
        found_set = {int(r[0]) for r in found_rows}
        for sid in missing_lookup:
            ckey = f"apollo:mon:valid_sub:{deployment_id}:{sid}"
            if sid in found_set:
                valid.add(sid)
                _redis_set_str(ckey, "1", VALID_SUB_CACHE_TTL)
            else:
                _redis_set_str(ckey, "0", 60)

    return valid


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


def _nudge_flag_key(user_id: int) -> str:
    return f"apollo:mon:nudge_flag:{user_id}"


def set_pending_nudge_flag(user_id: int, has_pending: bool) -> None:
    _redis_set_str(_nudge_flag_key(user_id), "1" if has_pending else "0", NUDGE_FLAG_TTL)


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
    """Fast Redis-guarded lookup: queries PostgreSQL only when the clerk's pending-nudge flag is active."""
    flag = _redis_get_str(_nudge_flag_key(user_id))
    if flag == "0":
        return []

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
    set_pending_nudge_flag(user_id, len(rows) > 0)
    return [serialize_nudge(r) for r in rows]


def refresh_pending_nudge_flag_after_ack(user_id: int) -> None:
    remaining = (
        db.session.query(func.count(SupervisorNudge.id))
        .filter(
            SupervisorNudge.recipient_id == user_id,
            SupervisorNudge.acknowledged_at.is_(None),
        )
        .scalar()
        or 0
    )
    set_pending_nudge_flag(user_id, int(remaining) > 0)


def record_web_heartbeat(user: models.User, payload: Dict[str, Any]) -> Dict[str, Any]:
    """Store multi-tab clerk presence in Redis (zero SQL on steady-state heartbeats) and return collisions + nudges."""
    now_epoch = time.time()
    dep_id = user.deployment_id
    meta_key = _tabs_meta_key(dep_id, user.id)
    prev_meta = _redis_get_json(meta_key) or {}
    prev_hb = float(prev_meta.get("last_heartbeat_ts") or 0.0)
    prev_open_subs = {int(s) for s in (prev_meta.get("open_submission_ids") or []) if s}

    # Per-user rate limit guard (prevents burst spam from starving workers)
    is_rate_limited = prev_hb > 0 and (now_epoch - prev_hb) < HEARTBEAT_MIN_INTERVAL_SECONDS

    raw_tabs = payload.get("tabs")
    has_leader = bool(payload.get("leader_tab_id"))
    if isinstance(raw_tabs, list) and len(raw_tabs) > 0:
        sanitized_tabs = [
            sanitize_tab_descriptor(t, now_epoch)
            for t in raw_tabs[:MAX_TRACKED_TABS_PER_CLERK]
            if isinstance(t, dict)
        ]
    else:
        sanitized_tabs = [sanitize_tab_descriptor(payload, now_epoch)]

    if not sanitized_tabs:
        sanitized_tabs = [sanitize_tab_descriptor({}, now_epoch)]

    # Validate candidate submission_ids against this deployment (cached 5m in Redis)
    candidate_sub_ids = [int(t["submission_id"]) for t in sanitized_tabs if t.get("submission_id")]
    valid_sub_ids = _filter_valid_deployment_submission_ids(dep_id, candidate_sub_ids)
    for t in sanitized_tabs:
        if t.get("submission_id") and int(t["submission_id"]) not in valid_sub_ids:
            t["submission_id"] = None
            if t.get("page_kind") == "submission":
                t["page_kind"] = "other"

    tabs_map = _save_clerk_tabs_map(
        deployment_id=dep_id,
        user_id=user.id,
        tabs_to_upsert=sanitized_tabs,
        replace_all=has_leader,
        now_epoch=now_epoch,
    )
    merged = merge_clerk_tabs(tabs_map, now_epoch, WEB_HEARTBEAT_OFFLINE_SECONDS)
    status = merged["web_status"]

    # Credit active work time once per interval (not multiplied by tab count!)
    if status == "ACTIVE" and not is_rate_limited:
        if prev_hb > 0 and (now_epoch - prev_hb) <= 70:
            delta = max(1, min(35, int(now_epoch - prev_hb)))
        else:
            delta = 10
        _redis_incr_active_seconds(dep_id, user.id, delta)

    current_open_subs = set(merged["open_submission_ids"])
    closed_subs = prev_open_subs - current_open_subs
    for old_sid in closed_subs:
        _remove_submission_viewer(dep_id, old_sid, user.id)

    _redis_set_json(
        meta_key,
        {
            "last_heartbeat_ts": now_epoch if not is_rate_limited else prev_hb,
            "open_submission_ids": sorted(current_open_subs),
        },
        WEB_PRESENCE_TTL,
    )

    phone_doc = _redis_get_json(f"apollo:mon:phone:{dep_id}:{user.id}")
    phone_calling = bool(
        phone_doc and phone_doc.get("phone_call_state") in ("ON_CALL", "DIALING_OUTGOING", "RINGING_INCOMING")
    )
    calling_sub_id = int(phone_doc["active_call_submission_id"]) if (phone_doc and phone_doc.get("active_call_submission_id")) else None

    collisions_by_submission: Dict[str, List[Dict[str, Any]]] = {}
    clerk_label = user.display_name or user.email
    for sid in sorted(current_open_subs):
        v_state = "calling" if (phone_calling and (calling_sub_id is None or calling_sub_id == sid)) else "viewing"
        _put_submission_viewer(dep_id, sid, user.id, clerk_label, v_state, now_epoch)
        raw_viewers = _get_submission_viewers_map(dep_id, sid)
        others = filter_other_submission_viewers(raw_viewers, user.id, now_epoch, SUB_VIEWER_TTL)
        if others:
            collisions_by_submission[str(sid)] = others

    primary_tab = merged["primary_tab"]
    primary_sub_id = primary_tab.get("submission_id") if primary_tab else None
    primary_others = collisions_by_submission.get(str(primary_sub_id), []) if primary_sub_id else []

    pending_nudges = get_pending_nudges_for_user(user.id)
    return {
        "presence_status": status,
        "tab_count": merged["tab_count"],
        "other_viewers": primary_others,
        "collisions_by_submission": collisions_by_submission,
        "pending_nudges": pending_nudges,
    }


def clear_user_live_presence(user: models.User) -> None:
    """Immediately mark clerk offline in Redis and release all open submission collision locks."""
    if not user or getattr(user, "id", None) is None:
        return
    dep_id = user.deployment_id
    meta = _redis_get_json(_tabs_meta_key(dep_id, user.id))
    for sid in (meta.get("open_submission_ids") or []) if meta else []:
        if sid:
            _remove_submission_viewer(dep_id, int(sid), user.id)
    _redis_delete(
        _tabs_hash_key(dep_id, user.id),
        _tabs_meta_key(dep_id, user.id),
        f"apollo:mon:web:{dep_id}:{user.id}",
        f"apollo:mon:phone:{dep_id}:{user.id}",
    )
    invalidate_wallboard_cache(dep_id)


def record_phone_telemetry(device: ClerkDevice, payload: Dict[str, Any]) -> Dict[str, Any]:
    """Persist Companion Android App live call state & health telemetry in Redis and ClerkDevice."""
    now_epoch = time.time()
    sanitized = sanitize_phone_telemetry_payload(payload, now_epoch)
    user = device.user
    dep_id = device.deployment_id

    active_sub_id = sanitized.get("active_call_submission_id")
    if active_sub_id:
        valid = _filter_valid_deployment_submission_ids(dep_id, [int(active_sub_id)])
        if int(active_sub_id) not in valid:
            sanitized["active_call_submission_id"] = None
            active_sub_id = None

    phone_key = f"apollo:mon:phone:{dep_id}:{device.user_id}"
    prev = _redis_get_json(phone_key)
    _redis_set_json(phone_key, sanitized, PHONE_TELEMETRY_TTL)

    if active_sub_id and user and sanitized["phone_call_state"] in ("ON_CALL", "DIALING_OUTGOING"):
        _put_submission_viewer(
            dep_id,
            int(active_sub_id),
            user.id,
            user.display_name or user.email,
            "calling",
            now_epoch,
        )

    prev_state = prev.get("phone_call_state") if prev else None
    prev_dir = prev.get("active_call_direction") if prev else None
    prev_phone = prev.get("active_call_phone") if prev else None
    prev_sub = prev.get("active_call_submission_id") if prev else None
    prev_perm = prev.get("permissions_ok") if prev else None
    prev_folder = prev.get("recordings_folder_ok") if prev else None
    last_db_epoch = _epoch_utc(device.last_seen_at) or 0.0

    call_live_changed = (
        prev_state != sanitized["phone_call_state"]
        or prev_dir != sanitized.get("active_call_direction")
        or prev_phone != sanitized.get("active_call_phone")
        or prev_sub != sanitized.get("active_call_submission_id")
    )
    state_changed = (
        call_live_changed
        or prev_perm != sanitized["permissions_ok"]
        or prev_folder != sanitized["recordings_folder_ok"]
        or device.last_telemetry is None
    )
    if state_changed or (now_epoch - last_db_epoch) >= 45:
        device.last_seen_at = now_naive_utc()
        device.last_telemetry = sanitized
        db.session.commit()

    if state_changed:
        invalidate_wallboard_cache(dep_id)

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
    """Safely write a durable ClerkActivityLog row and bust wallboard caches immediately."""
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
        invalidate_wallboard_cache(user.deployment_id)
        return entry
    except Exception:
        logger.exception("Failed to write ClerkActivityLog (%s) for user_id=%s", action_type, getattr(user, "id", None))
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
    # "today" uses Addis Ababa (or deployment configured non-UTC) local midnight converted to naive UTC
    day_start_utc, _ = _current_local_day_info(now)
    return day_start_utc


def _load_or_compute_sql_aggregates(deployment_id: int, window_code: str) -> Dict[str, Any]:
    """Cache heavy SQL aggregations across ClerkActivityLog & ContactHistory for 30s (busted immediately on new activity)."""
    cache_key = f"apollo:mon:sql_agg:{deployment_id}:{window_code}"
    cached = _redis_get_json(cache_key)
    if cached is not None:
        return cached

    now_dt = now_naive_utc()
    cutoff_dt = _resolve_window_cutoff(window_code)
    cutoff_15m = now_dt - timedelta(minutes=15)

    # Distinct checklist count per clerk (counts once on first verified field, per user requirement)
    verified_distinct_target = case(
        (
            ClerkActivityLog.action_type == "SUBMISSION_VERIFIED",
            func.coalesce(ClerkActivityLog.submission_id, -ClerkActivityLog.id),
        ),
        else_=None,
    )
    touched_distinct_target = case(
        (
            ClerkActivityLog.action_type.in_(
                ["SUBMISSION_EDITED", "SUBMISSION_VERIFIED", "SUBMISSION_QUARANTINED", "MASTER_EDITED"]
            ),
            func.coalesce(ClerkActivityLog.submission_id, -ClerkActivityLog.id),
        ),
        else_=None,
    )

    act_query = db.session.query(
        ClerkActivityLog.user_id.label("user_id"),
        func.count(func.distinct(verified_distinct_target)).label("verified_count"),
        func.count(func.distinct(touched_distinct_target)).label("submissions_touched"),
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

    act_stats_by_user: Dict[str, Dict[str, Any]] = {}
    for row in act_query.group_by(ClerkActivityLog.user_id).all():
        act_stats_by_user[str(row.user_id)] = {
            "verified_count": int(row.verified_count or 0),
            "submissions_touched": int(row.submissions_touched or 0),
            "quarantined_count": int(row.quarantined_count or 0),
            "comments_count": int(row.comments_count or 0),
            "fast_verifications": int(row.fast_verifications or 0),
            "avg_dwell_seconds": int(round(float(row.avg_dwell))) if row.avg_dwell is not None else None,
            "last_activity_iso": _iso_utc(row.last_activity_at),
        }

    recent_edits_rows = (
        db.session.query(ClerkActivityLog.user_id, func.count(ClerkActivityLog.id))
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
    recent_edits_15m_map = {str(uid): int(cnt or 0) for uid, cnt in recent_edits_rows}

    effective_call_ts = func.coalesce(models.ContactHistory.started_at, models.ContactHistory.created)
    has_audio_cond = sa.and_(
        models.ContactHistory.audio_file_path.isnot(None),
        models.ContactHistory.audio_file_path != "",
    )
    call_query = (
        db.session.query(
            models.ContactHistory.user_id.label("user_id"),
            func.count(models.ContactHistory.id).label("total_calls"),
            func.sum(case((models.ContactHistory.call_direction != "INCOMING", 1), else_=0)).label("outgoing_calls"),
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
            func.sum(case((models.ContactHistory.status == "COMPLETED", 1), else_=0)).label("completed_calls"),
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

    call_stats_by_user: Dict[str, Dict[str, Any]] = {}
    for row in call_query.group_by(models.ContactHistory.user_id).all():
        completed = int(row.completed_calls or 0)
        talk_sec = int(row.talk_seconds or 0)
        recorded = int(row.recorded_calls or 0)
        call_stats_by_user[str(row.user_id)] = {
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
            "last_call_iso": _iso_utc(row.last_call_at),
        }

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
    incoming_statuses_by_user: Dict[str, List[str]] = {}
    completed_audio_by_user: Dict[str, List[bool]] = {}
    for rc in recent_calls:
        if rc.user_id is None:
            continue
        ukey = str(rc.user_id)
        if rc.call_direction == "INCOMING":
            lst = incoming_statuses_by_user.setdefault(ukey, [])
            if len(lst) < 5:
                lst.append(rc.status or "")
        if rc.status == "COMPLETED":
            alst = completed_audio_by_user.setdefault(ukey, [])
            if len(alst) < 3:
                alst.append(bool(rc.audio_file_path))

    pending_nudge_counts = {
        str(uid): int(cnt or 0)
        for uid, cnt in (
            db.session.query(SupervisorNudge.recipient_id, func.count(SupervisorNudge.id))
            .filter(
                SupervisorNudge.deployment_id == deployment_id,
                SupervisorNudge.acknowledged_at.is_(None),
            )
            .group_by(SupervisorNudge.recipient_id)
            .all()
        )
    }

    agg = {
        "act_stats_by_user": act_stats_by_user,
        "recent_edits_15m_map": recent_edits_15m_map,
        "call_stats_by_user": call_stats_by_user,
        "incoming_statuses_by_user": incoming_statuses_by_user,
        "completed_audio_by_user": completed_audio_by_user,
        "pending_nudge_counts": pending_nudge_counts,
    }
    _redis_set_json(cache_key, agg, SQL_AGG_CACHE_TTL)
    return agg


def _parse_iso_naive(iso_str: Optional[str]) -> Optional[datetime]:
    if not iso_str:
        return None
    try:
        return datetime.fromisoformat(iso_str.rstrip("Z"))
    except ValueError:
        return None


def _resolve_tab_screen_info(
    tab: Dict[str, Any],
    sub_summary_map: Dict[int, Dict[str, Any]],
    form_summary_map: Dict[int, str],
    now_epoch: float,
) -> Dict[str, Any]:
    """Build a guaranteed-valid link or plain-text screen descriptor for a single tab."""
    kind = tab.get("page_kind") or "other"
    sid = tab.get("submission_id")
    fid = tab.get("form_id")
    opened_ts = float(tab.get("opened_ts") or now_epoch)
    dwell_sec = max(0, int(now_epoch - opened_ts))

    if kind == "submission" and sid and int(sid) in sub_summary_map:
        sub = sub_summary_map[int(sid)]
        return {
            "kind": "submission",
            "submission_id": sub["id"],
            "url": sub["url"],
            "label": sub["short_label"],
            "sub_label": sub["location_name"],
            "dwell_formatted": format_duration(dwell_sec),
        }

    if kind == "submission_list" and fid and int(fid) in form_summary_map:
        fname = form_summary_map[int(fid)]
        return {
            "kind": "submission_list",
            "submission_id": None,
            "url": url_for("submissions.submission_list", form_id=int(fid)),
            "label": f"List: {fname}",
            "sub_label": "",
            "dwell_formatted": "",
        }

    if kind == "qa_list" and fid and int(fid) in form_summary_map:
        fname = form_summary_map[int(fid)]
        return {
            "kind": "qa_list",
            "submission_id": None,
            "url": url_for("submissions.quality_assurance_list", form_id=int(fid)),
            "label": f"QA: {fname}",
            "sub_label": "",
            "dwell_formatted": "",
        }

    if kind == "dashboard":
        return {
            "kind": "dashboard",
            "submission_id": None,
            "url": url_for("dashboard.index"),
            "label": "Dashboard",
            "sub_label": "",
            "dwell_formatted": "",
        }

    # Safe plain-text fallback (never renders a broken <a> link!)
    raw_lbl = (tab.get("page_label") or "").split(" · ")[0].strip()
    fallback_text = raw_lbl or (tab.get("page_path") or "Browsing Apollo")
    return {
        "kind": "other",
        "submission_id": None,
        "url": None,
        "label": fallback_text[:80],
        "sub_label": "",
        "dwell_formatted": "",
    }


def _safe_submission_edit_url(submission_id: Optional[int]) -> Optional[str]:
    if not submission_id:
        return None
    if has_app_context():
        try:
            return url_for("submissions.submission_edit", submission_id=int(submission_id))
        except Exception:
            pass
    return f"/submissions/{int(submission_id)}"


def _lookup_observer_by_trailing_phone(
    deployment_id: int,
    match_key: str,
    memo: Optional[Dict[str, Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Resolve trailing 9 Ethiopian digits to an Observer + active Submission (cached 5m in Redis)."""
    if memo is not None and match_key in memo:
        return memo[match_key]

    cache_key = f"apollo:mon:phone_obs:{deployment_id}:{match_key}"
    cached = _redis_get_json(cache_key)
    if isinstance(cached, dict) and "matched" in cached:
        result = dict(cached)
        if result.get("matched") and result.get("submission_id"):
            result["submission_url"] = _safe_submission_edit_url(result["submission_id"])
        if memo is not None:
            memo[match_key] = result
        return result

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
                .options(joinedload(models.Participant.location))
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
            models.Participant.query.options(joinedload(models.Participant.location))
            .join(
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
            models.Submission.query.options(
                joinedload(models.Submission.participant).joinedload(models.Participant.location),
                joinedload(models.Submission.location),
                joinedload(models.Submission.form),
            )
            .filter(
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
            models.Submission.query.options(
                joinedload(models.Submission.location),
                joinedload(models.Submission.form),
            )
            .join(models.Form, models.Submission.form_id == models.Form.id)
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

    if participant is None and matched_submission is None:
        miss_doc: Dict[str, Any] = {"matched": False, "reason": "unmatched_number"}
        _redis_set_json(cache_key, miss_doc, LIVE_OBSERVER_PHONE_CACHE_TTL)
        if memo is not None:
            memo[match_key] = miss_doc
        return miss_doc

    loc_name = ""
    if participant is not None and getattr(participant, "location", None):
        loc_name = participant.location.name or ""
    elif matched_submission is not None and getattr(matched_submission, "location", None):
        loc_name = matched_submission.location.name or ""

    sub_id = matched_submission.id if matched_submission is not None else None
    form_name = (
        matched_submission.form.name
        if (matched_submission is not None and getattr(matched_submission, "form", None))
        else ""
    )

    cache_doc: Dict[str, Any] = {
        "matched": True,
        "observer_id": str(participant.participant_id or "") if participant is not None else "",
        "observer_name": str((participant.name if participant is not None else "") or "Observer"),
        "location_name": loc_name,
        "submission_id": sub_id,
        "form_name": form_name,
    }
    _redis_set_json(cache_key, cache_doc, LIVE_OBSERVER_PHONE_CACHE_TTL)

    resolved = {
        **cache_doc,
        "submission_url": _safe_submission_edit_url(sub_id),
    }
    if memo is not None:
        memo[match_key] = resolved
    return resolved


def _resolve_active_call_observer_info(
    deployment_id: int,
    active_sub_id: Optional[int],
    active_phone: Optional[str],
    sub_summary_map: Dict[int, Dict[str, Any]],
    phone_memo: Optional[Dict[str, Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Resolve who a clerk is talking with during a live active/ringing/dialing call."""
    if active_sub_id and int(active_sub_id) in sub_summary_map:
        sinfo = sub_summary_map[int(active_sub_id)]
        if sinfo.get("observer_id") or sinfo.get("observer_name"):
            return {
                "matched": True,
                "observer_id": sinfo.get("observer_id") or "",
                "observer_name": sinfo.get("observer_name") or "Observer",
                "location_name": sinfo.get("location_name") or "",
                "submission_id": sinfo["id"],
                "submission_url": sinfo["url"],
                "form_name": sinfo.get("form_name") or "",
            }

    clean_phone = (active_phone or "").strip()
    if not clean_phone or clean_phone.lower() in ("unknown", "private", "restricted", "anonymous", "-1", "-2"):
        if active_sub_id and int(active_sub_id) in sub_summary_map:
            sinfo = sub_summary_map[int(active_sub_id)]
            return {
                "matched": True,
                "observer_id": "",
                "observer_name": sinfo.get("location_name") or "Observer",
                "location_name": sinfo.get("location_name") or "",
                "submission_id": sinfo["id"],
                "submission_url": sinfo["url"],
                "form_name": sinfo.get("form_name") or "",
            }
        return {"matched": False, "reason": "number_pending"}

    match_key = trailing_phone_key(clean_phone, 9)
    if len(match_key) != 9:
        return {"matched": False, "reason": "unmatched_number"}

    return _lookup_observer_by_trailing_phone(deployment_id, match_key, memo=phone_memo)


def get_live_phone_states_for_devices(
    deployment_id: int,
    devices: Iterable[ClerkDevice],
) -> Dict[int, Dict[str, Any]]:
    """Batch-read live Redis phone states & matched observers for CompanionCallsAdminView."""
    dev_list = [d for d in devices if d and d.user_id]
    if not dev_list:
        return {}

    now_epoch = time.time()
    active_devs = [d for d in dev_list if d.is_active]
    phone_keys = [f"apollo:mon:phone:{deployment_id}:{d.user_id}" for d in active_devs]
    raw_phones = _redis_mget_strings(phone_keys) if phone_keys else []

    live_by_user: Dict[int, Dict[str, Any]] = {}
    referenced_sub_ids: set[int] = set()
    for dev, p_str in zip(active_devs, raw_phones):
        if not p_str:
            continue
        try:
            pdoc = json.loads(p_str)
            if isinstance(pdoc, dict):
                live_by_user[dev.user_id] = pdoc
                if pdoc.get("active_call_submission_id"):
                    referenced_sub_ids.add(int(pdoc["active_call_submission_id"]))
        except Exception:
            pass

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
            obs_id = str(s.participant.participant_id or "") if s.participant else ""
            obs_name = str((s.participant.name if s.participant else "") or "Observer") if s.participant else ""
            sub_summary_map[s.id] = {
                "id": s.id,
                "url": _safe_submission_edit_url(s.id),
                "form_name": s.form.name if s.form else "Submission",
                "observer_id": obs_id,
                "observer_name": obs_name,
                "location_name": s.location.name if s.location else "",
            }

    phone_memo: Dict[str, Dict[str, Any]] = {}
    result: Dict[int, Dict[str, Any]] = {}
    for dev in active_devs:
        live_phone = live_by_user.get(dev.user_id)
        fallback_phone = dev.last_telemetry if isinstance(dev.last_telemetry, dict) else None
        telemetry = live_phone or fallback_phone or {}

        last_seen_ts: Optional[float] = None
        if live_phone and live_phone.get("updated_ts"):
            last_seen_ts = float(live_phone["updated_ts"])
        elif dev.last_seen_at:
            last_seen_ts = _epoch_utc(dev.last_seen_at)

        phone_online = bool(last_seen_ts and (now_epoch - last_seen_ts) <= PHONE_TELEMETRY_TTL)
        call_state = telemetry.get("phone_call_state", "READY") if phone_online else "OFFLINE"
        is_on_call = phone_online and call_state in ("ON_CALL", "DIALING_OUTGOING", "RINGING_INCOMING")

        active_phone = telemetry.get("active_call_phone") if is_on_call else None
        active_dir = telemetry.get("active_call_direction") if is_on_call else None
        if is_on_call and not active_dir:
            active_dir = "INCOMING" if call_state == "RINGING_INCOMING" else "OUTGOING_WEB"
        active_sub_id = telemetry.get("active_call_submission_id") if is_on_call else None

        started_ts: Optional[float] = None
        elapsed_sec = 0
        if is_on_call:
            raw_st = telemetry.get("active_call_started_ts") or last_seen_ts or now_epoch
            started_ts = float(raw_st)
            elapsed_sec = max(0, int(now_epoch - started_ts))

        observer_info = (
            _resolve_active_call_observer_info(
                deployment_id=deployment_id,
                active_sub_id=int(active_sub_id) if active_sub_id else None,
                active_phone=active_phone,
                sub_summary_map=sub_summary_map,
                phone_memo=phone_memo,
            )
            if is_on_call
            else None
        )

        result[dev.user_id] = {
            "phone_online": phone_online,
            "phone_call_state": call_state,
            "is_on_call": is_on_call,
            "active_call_direction": active_dir,
            "active_call_phone": active_phone,
            "active_call_started_ts": started_ts,
            "active_call_elapsed_seconds": elapsed_sec,
            "active_call_elapsed": format_duration(elapsed_sec) if is_on_call else "",
            "active_call_observer": observer_info,
        }

    return result


def _load_or_build_base_snapshot(deployment_id: int, window_code: str) -> Dict[str, Any]:
    """Build or serve the 8-second cached deployment snapshot shared across all open Admin tabs."""
    cache_key = f"apollo:mon:wallboard:{deployment_id}:{window_code}"
    cached = _redis_get_json(cache_key)
    if cached is not None:
        return cached

    now_dt = now_naive_utc()
    now_epoch = time.time()
    _, local_day_key = _current_local_day_info(now_dt)

    users = (
        models.User.query.options(joinedload(models.User.roles))
        .filter_by(deployment_id=deployment_id, active=True)
        .order_by(models.User.email.asc())
        .all()
    )
    user_ids = [u.id for u in users]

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

    # Batched Redis reads (pipeline for tab hashes + MGET for phone telemetry & daily active seconds)
    all_tabs_by_user = _batch_load_all_clerk_tabs(deployment_id, user_ids)
    phone_keys = [f"apollo:mon:phone:{deployment_id}:{uid}" for uid in user_ids]
    active_sec_keys = [_active_sec_key(deployment_id, local_day_key, uid) for uid in user_ids]

    raw_phones = _redis_mget_strings(phone_keys)
    raw_active_secs = _redis_mget_strings(active_sec_keys)

    phone_live_by_user: Dict[int, Dict[str, Any]] = {}
    active_sec_by_user: Dict[int, int] = {}
    referenced_sub_ids: set[int] = set()
    referenced_form_ids: set[int] = set()
    merged_tabs_by_user: Dict[int, Dict[str, Any]] = {}

    for uid, p_str, a_str in zip(user_ids, raw_phones, raw_active_secs):
        if p_str:
            try:
                pdoc = json.loads(p_str)
                if isinstance(pdoc, dict):
                    phone_live_by_user[uid] = pdoc
                    if pdoc.get("active_call_submission_id"):
                        referenced_sub_ids.add(int(pdoc["active_call_submission_id"]))
            except Exception:
                pass
        if a_str:
            try:
                active_sec_by_user[uid] = max(0, int(a_str))
            except ValueError:
                active_sec_by_user[uid] = 0

        merged_tabs = merge_clerk_tabs(all_tabs_by_user.get(uid, {}), now_epoch, WEB_HEARTBEAT_OFFLINE_SECONDS)
        merged_tabs_by_user[uid] = merged_tabs
        for t in merged_tabs["live_tabs"]:
            if t.get("submission_id"):
                referenced_sub_ids.add(int(t["submission_id"]))
            if t.get("form_id"):
                referenced_form_ids.add(int(t["form_id"]))

    # Batch-resolve valid Submissions & Forms in this deployment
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
            obs_id = ""
            obs_name = ""
            if s.participant:
                obs_id = str(s.participant.participant_id or "")
                obs_name = str(s.participant.name or "Observer")
                obs_label = f"{obs_id} ({obs_name})" if obs_id else obs_name
            loc_name = s.location.name if s.location else ""
            form_name = s.form.name if s.form else "Submission"
            sub_summary_map[s.id] = {
                "id": s.id,
                "url": _safe_submission_edit_url(s.id),
                "form_name": form_name,
                "observer_id": obs_id,
                "observer_name": obs_name,
                "observer_label": obs_label,
                "location_name": loc_name,
                "short_label": f"#{s.id} · {obs_label or form_name}",
            }

    form_summary_map: Dict[int, str] = {}
    if referenced_form_ids:
        forms_rows = (
            db.session.query(models.Form.id, models.Form.name)
            .filter(
                models.Form.deployment_id == deployment_id,
                models.Form.id.in_(referenced_form_ids),
            )
            .all()
        )
        form_summary_map = {int(fid): (fname or f"Form #{fid}") for fid, fname in forms_rows}

    sql_agg = _load_or_compute_sql_aggregates(deployment_id, window_code)
    act_stats_by_user = sql_agg["act_stats_by_user"]
    recent_edits_15m_map = sql_agg["recent_edits_15m_map"]
    call_stats_by_user = sql_agg["call_stats_by_user"]
    incoming_statuses_by_user = sql_agg["incoming_statuses_by_user"]
    completed_audio_by_user = sql_agg["completed_audio_by_user"]
    pending_nudge_counts = sql_agg["pending_nudge_counts"]

    all_clerks: List[Dict[str, Any]] = []
    active_calls_now: List[Dict[str, Any]] = []
    live_phone_obs_memo: Dict[str, Dict[str, Any]] = {}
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

    for u in users:
        ukey = str(u.id)
        merged_tabs = merged_tabs_by_user[u.id]
        web_status = merged_tabs["web_status"]
        idle_seconds = int(merged_tabs["idle_seconds"])
        tab_count = int(merged_tabs["tab_count"])

        primary_screen = None
        other_tabs_screens: List[Dict[str, Any]] = []
        if web_status != "OFFLINE" and merged_tabs["primary_tab"]:
            primary_screen = _resolve_tab_screen_info(
                merged_tabs["primary_tab"], sub_summary_map, form_summary_map, now_epoch
            )
            for ot in merged_tabs["other_tabs"]:
                other_tabs_screens.append(
                    _resolve_tab_screen_info(ot, sub_summary_map, form_summary_map, now_epoch)
                )

        dev = device_by_user.get(u.id)
        is_paired = dev is not None
        live_phone = phone_live_by_user.get(u.id)
        fallback_phone = dev.last_telemetry if (dev and isinstance(dev.last_telemetry, dict)) else None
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
            phone_telemetry.get("phone_call_state", "READY")
            if phone_online
            else ("OFFLINE" if is_paired else "UNPAIRED")
        )

        is_active_call = phone_online and phone_call_state in ("ON_CALL", "DIALING_OUTGOING", "RINGING_INCOMING")
        active_call_elapsed_sec = 0
        active_call_started_ts: Optional[float] = None
        active_call_phone: Optional[str] = None
        active_call_direction: Optional[str] = None
        active_call_observer: Optional[Dict[str, Any]] = None

        if is_active_call:
            raw_started_ts = phone_telemetry.get("active_call_started_ts") or phone_last_seen_ts or now_epoch
            active_call_started_ts = float(raw_started_ts)
            active_call_elapsed_sec = max(0, int(now_epoch - active_call_started_ts))
            active_call_phone = phone_telemetry.get("active_call_phone")
            active_call_direction = phone_telemetry.get("active_call_direction")
            if not active_call_direction:
                active_call_direction = (
                    "INCOMING" if phone_call_state == "RINGING_INCOMING" else "OUTGOING_WEB"
                )
            raw_active_sub = phone_telemetry.get("active_call_submission_id")
            active_call_observer = _resolve_active_call_observer_info(
                deployment_id=deployment_id,
                active_sub_id=int(raw_active_sub) if raw_active_sub else None,
                active_phone=active_call_phone,
                sub_summary_map=sub_summary_map,
                phone_memo=live_phone_obs_memo,
            )

        act_st = act_stats_by_user.get(ukey, {})
        call_st = call_stats_by_user.get(ukey, {})

        consec_missed = 0
        for st in incoming_statuses_by_user.get(ukey, []):
            if st == "MISSED":
                consec_missed += 1
            else:
                break

        active_sec_today = active_sec_by_user.get(u.id, 0)

        candidate_dates = [
            dt
            for dt in (
                _parse_iso_naive(act_st.get("last_activity_iso")),
                _parse_iso_naive(call_st.get("last_call_iso")),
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
            "last_3_completed_has_audio": completed_audio_by_user.get(ukey, []),
            "fast_verifications_under_10s": act_st.get("fast_verifications", 0),
            "short_completed_calls_under_8s": call_st.get("short_completed_calls", 0),
            "recent_edits_15m": recent_edits_15m_map.get(ukey, 0),
        }
        anomalies = evaluate_clerk_anomalies(rule_input, now_epoch)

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

        role_names = [r.name for r in (u.roles or [])]
        all_clerks.append(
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
                "tab_count": tab_count,
                "extra_tab_count": max(0, tab_count - 1),
                "current_screen": primary_screen,
                "other_tabs": other_tabs_screens,
                "active_work_today": format_active_work_duration(active_sec_today),
                "active_seconds_today": active_sec_today,
                "is_paired": is_paired,
                "device_id": dev.id if dev else None,
                "device_name": dev.device_name if dev else "",
                "has_fcm_token": bool(dev and dev.fcm_token),
                "phone_online": phone_online,
                "phone_call_state": phone_call_state,
                "active_call_phone": active_call_phone,
                "active_call_direction": active_call_direction,
                "active_call_started_ts": active_call_started_ts,
                "active_call_elapsed_seconds": active_call_elapsed_sec,
                "active_call_elapsed": format_duration(active_call_elapsed_sec)
                if is_active_call
                else "00m 00s",
                "active_call_observer": active_call_observer,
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
                "pending_nudges_count": int(pending_nudge_counts.get(ukey, 0)),
                "anomalies": anomalies,
            }
        )

    def _row_sort_key(row: Dict[str, Any]):
        call_rank = 0 if row["phone_call_state"] in ("ON_CALL", "RINGING_INCOMING", "DIALING_OUTGOING") else 1
        pres_rank = {"ACTIVE": 0, "IDLE": 1, "OFFLINE": 2}.get(row["web_status"], 3)
        alert_rank = 0 if row["anomalies"] else 1
        pair_rank = 0 if row["is_paired"] else 1
        return (call_rank, pres_rank, alert_rank, pair_rank, row["display_name"].lower())

    all_clerks.sort(key=_row_sort_key)

    for c_row in all_clerks:
        if c_row["phone_call_state"] in ("ON_CALL", "DIALING_OUTGOING", "RINGING_INCOMING"):
            active_calls_now.append(
                {
                    "user_id": c_row["user_id"],
                    "display_name": c_row["display_name"],
                    "username": c_row["username"],
                    "email": c_row["email"],
                    "device_name": c_row["device_name"],
                    "phone_call_state": c_row["phone_call_state"],
                    "active_call_direction": c_row["active_call_direction"],
                    "active_call_phone": c_row["active_call_phone"],
                    "active_call_started_ts": c_row["active_call_started_ts"],
                    "active_call_elapsed_seconds": c_row["active_call_elapsed_seconds"],
                    "active_call_elapsed": c_row["active_call_elapsed"],
                    "active_call_observer": c_row["active_call_observer"],
                }
            )

    base_snap = {
        "generated_at": _iso_utc(now_dt),
        "timezone": _configured_monitor_tz(),
        "window": window_code,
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
        "active_calls_now": active_calls_now,
        "clerks": all_clerks,
    }
    _redis_set_json(cache_key, base_snap, WALLBOARD_SNAPSHOT_CACHE_TTL)
    return base_snap


def build_clerk_monitor_snapshot(
    deployment_id: int,
    window: str = "today",
    alert_filter: str = "",
    presence_filter: str = "",
    search_q: str = "",
) -> Dict[str, Any]:
    """Return the cached deployment wallboard snapshot filtered by the Admin's active UI controls."""
    window_code = (window or "today").strip().lower()
    if window_code not in ("1h", "today", "24h", "all"):
        window_code = "today"

    base = _load_or_build_base_snapshot(deployment_id, window_code)
    clean_search = (search_q or "").strip().lower()
    clean_alert = (alert_filter or "").strip().upper()
    clean_presence = (presence_filter or "").strip().upper()

    if not clean_search and not clean_alert and not clean_presence:
        return base

    filtered_clerks: List[Dict[str, Any]] = []
    for c in base.get("clerks", []):
        if clean_search:
            scr = c.get("current_screen") or {}
            obs = c.get("active_call_observer") or {}
            other_lbls = " ".join((ot.get("label") or "") for ot in (c.get("other_tabs") or []))
            haystack = " ".join(
                [
                    c.get("display_name") or "",
                    c.get("email") or "",
                    c.get("username") or "",
                    c.get("device_name") or "",
                    c.get("active_call_phone") or "",
                    obs.get("observer_name") or "",
                    obs.get("observer_id") or "",
                    obs.get("location_name") or "",
                    scr.get("label") or "",
                    other_lbls,
                ]
            ).lower()
            if clean_search not in haystack:
                continue

        anomalies = c.get("anomalies") or []
        if clean_alert:
            if clean_alert == "ANY":
                if not anomalies:
                    continue
            elif not any(a.get("code") == clean_alert for a in anomalies):
                continue

        if clean_presence:
            w_st = c.get("web_status")
            p_st = c.get("phone_call_state")
            if clean_presence == "ONLINE" and w_st == "OFFLINE":
                continue
            elif clean_presence == "ON_CALL" and p_st not in ("ON_CALL", "DIALING_OUTGOING", "RINGING_INCOMING"):
                continue
            elif clean_presence in ("ACTIVE", "IDLE", "OFFLINE") and w_st != clean_presence:
                continue

        filtered_clerks.append(c)

    return {
        **base,
        "clerks": filtered_clerks,
    }


def build_clerk_timeline(deployment_id: int, clerk_user_id: int, limit: int = 60) -> Optional[Dict[str, Any]]:
    """Build chronological Click-to-Inspect timeline merging edits, logins, nudges, open tabs, and playable calls."""
    clerk = models.User.query.filter_by(id=clerk_user_id, deployment_id=deployment_id).first()
    if not clerk:
        return None

    now_epoch = time.time()
    dev = (
        ClerkDevice.query.filter_by(deployment_id=deployment_id, user_id=clerk.id, is_active=True)
        .order_by(ClerkDevice.paired_at.desc())
        .first()
    )
    live_phone = _redis_get_json(f"apollo:mon:phone:{deployment_id}:{clerk.id}")
    phone_telemetry = live_phone or (dev.last_telemetry if (dev and isinstance(dev.last_telemetry, dict)) else {}) or {}

    # Include live open browser tabs summary for the inspector
    tabs_map = _load_clerk_tabs_map(deployment_id, clerk.id)
    merged_tabs = merge_clerk_tabs(tabs_map, now_epoch, WEB_HEARTBEAT_OFFLINE_SECONDS)
    open_sub_ids = merged_tabs["open_submission_ids"]
    valid_subs = _filter_valid_deployment_submission_ids(deployment_id, open_sub_ids)

    open_tabs_info: List[Dict[str, Any]] = []
    for t in merged_tabs["live_tabs"]:
        sid = t.get("submission_id")
        if sid and int(sid) in valid_subs:
            open_tabs_info.append(
                {
                    "label": f"Submission #{sid}",
                    "url": url_for("submissions.submission_edit", submission_id=int(sid)),
                    "focused": bool(t.get("focused")),
                }
            )
        else:
            lbl = (t.get("page_label") or t.get("page_path") or "Apollo Tab").split(" · ")[0]
            open_tabs_info.append({"label": lbl[:70], "url": None, "focused": bool(t.get("focused"))})

    activities = (
        ClerkActivityLog.query.filter_by(deployment_id=deployment_id, user_id=clerk.id)
        .order_by(ClerkActivityLog.created.desc())
        .limit(limit)
        .all()
    )

    # Validate submission links on timeline items so deleted submissions never produce dead links
    act_sub_ids = [int(a.submission_id) for a in activities if a.submission_id]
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
    call_sub_ids = [int(c.submission_id) for c in calls if c.submission_id]
    valid_timeline_subs = _filter_valid_deployment_submission_ids(deployment_id, act_sub_ids + call_sub_ids)

    nudges = (
        SupervisorNudge.query.options(joinedload(SupervisorNudge.sender))
        .filter_by(deployment_id=deployment_id, recipient_id=clerk.id)
        .order_by(SupervisorNudge.created.desc())
        .limit(20)
        .all()
    )

    events: List[Dict[str, Any]] = []

    for act in activities:
        has_valid_sub = bool(act.submission_id and int(act.submission_id) in valid_timeline_subs)
        sub_url = (
            url_for("submissions.submission_edit", submission_id=act.submission_id)
            if has_valid_sub
            else None
        )
        events.append(
            {
                "kind": "ACTIVITY",
                "action_type": act.action_type,
                "timestamp": _iso_utc(act.created),
                "sort_ts": _epoch_utc(act.created) or 0.0,
                "summary": act.summary,
                "submission_id": act.submission_id if has_valid_sub else None,
                "submission_url": sub_url,
                "dwell_seconds": act.dwell_seconds,
            }
        )

    for c in calls:
        ts = c.effective_timestamp
        has_valid_sub = bool(c.submission_id and int(c.submission_id) in valid_timeline_subs)
        sub_url = (
            url_for("submissions.submission_edit", submission_id=c.submission_id)
            if has_valid_sub
            else None
        )
        audio_url = url_for("calls.stream_call_audio", call_id=c.id) if c.has_audio else None
        download_url = url_for("calls.stream_call_audio", call_id=c.id, download=1) if c.has_audio else None
        dir_label = (
            "Incoming"
            if c.resolved_direction == "INCOMING"
            else ("Outgoing (Phone)" if c.resolved_direction == "OUTGOING_DIRECT" else "Outgoing (Web)")
        )
        obs_name = c.resolved_observer_name or (
            "Unmatched Caller" if c.resolved_direction == "INCOMING" else "Observer"
        )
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
                "submission_id": c.submission_id if has_valid_sub else None,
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
            "open_tabs": open_tabs_info,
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
    """Persist SupervisorNudge rows, set Redis nudge flags, and push optional FCM alerts."""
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

    # Arm Redis pending-nudge flags so recipients' next heartbeat fetches the new nudge
    for u in recipients:
        set_pending_nudge_flag(u.id, True)
    invalidate_wallboard_cache(deployment_id)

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
