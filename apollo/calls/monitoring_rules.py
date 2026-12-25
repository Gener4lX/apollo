# -*- coding: utf-8 -*-
"""Pure rule evaluation, presence classification, and telemetry sanitization helpers for clerk monitoring."""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

WEB_HEARTBEAT_OFFLINE_SECONDS = 65
WEB_IDLE_THRESHOLD_SECONDS = 120
EXTENDED_IDLE_ALERT_SECONDS = 900  # 15 minutes
PHONE_STALE_ALERT_SECONDS = 180  # 3 minutes
LOW_BATTERY_ALERT_PERCENT = 15
RUBBER_STAMP_DWELL_SECONDS = 10
SHORT_CALL_ALERT_SECONDS = 8
MISSING_AUDIO_MIN_DURATION_SECONDS = 15

VALID_PHONE_CALL_STATES = frozenset({"READY", "RINGING_INCOMING", "DIALING_OUTGOING", "ON_CALL"})
VALID_NUDGE_SEVERITIES = frozenset({"INFO", "WARNING", "URGENT"})


def classify_web_presence(
    now_epoch: float,
    last_heartbeat_ts: Optional[float],
    last_interaction_ts: Optional[float],
) -> Tuple[str, int]:
    """Return ``(status, idle_seconds)`` where status is ``ACTIVE``, ``IDLE``, or ``OFFLINE``."""
    if not last_heartbeat_ts or (now_epoch - float(last_heartbeat_ts)) > WEB_HEARTBEAT_OFFLINE_SECONDS:
        return "OFFLINE", 0

    interaction_ref = float(last_interaction_ts) if last_interaction_ts else float(last_heartbeat_ts)
    idle_seconds = max(0, int(now_epoch - interaction_ref))
    if idle_seconds >= WEB_IDLE_THRESHOLD_SECONDS:
        return "IDLE", idle_seconds
    return "ACTIVE", idle_seconds


def format_active_work_duration(total_seconds: Optional[int]) -> str:
    """Format accumulated active seconds as ``Xh Ym`` or ``Ym``."""
    sec = max(0, int(total_seconds or 0))
    if sec == 0:
        return "0m"
    if sec < 60:
        return f"{sec}s"
    minutes, _ = divmod(sec, 60)
    hours, rem_minutes = divmod(minutes, 60)
    if hours > 0:
        return f"{hours}h {rem_minutes:02d}m"
    return f"{rem_minutes}m"


def sanitize_phone_telemetry_payload(payload: Dict[str, Any], now_epoch: float) -> Dict[str, Any]:
    """Validate and normalize telemetry JSON reported by ApolloCompanionApp."""
    raw_state = str(payload.get("phone_call_state") or "READY").strip().upper()
    call_state = raw_state if raw_state in VALID_PHONE_CALL_STATES else "READY"

    raw_battery = payload.get("battery_percent")
    battery_percent: Optional[int] = None
    if raw_battery is not None:
        try:
            val = int(raw_battery)
            if 0 <= val <= 100:
                battery_percent = val
        except (TypeError, ValueError):
            battery_percent = None

    is_charging = bool(payload.get("is_charging", False))
    network_type = str(payload.get("network_type") or "UNKNOWN").strip().upper()[:24]

    try:
        pending_upload_count = max(0, int(payload.get("pending_upload_count") or 0))
    except (TypeError, ValueError):
        pending_upload_count = 0

    permissions_ok = bool(payload.get("permissions_ok", True))
    raw_missing = payload.get("missing_permissions")
    if isinstance(raw_missing, list):
        missing_permissions = [str(item).strip()[:64] for item in raw_missing if str(item).strip()][:10]
    else:
        missing_permissions = []

    recordings_folder_ok = bool(payload.get("recordings_folder_ok", True))
    recordings_folder_name = str(payload.get("recordings_folder_name") or "").strip()[:120]

    active_call_phone = str(payload.get("active_call_phone") or "").strip()[:64] or None
    active_call_direction = str(payload.get("active_call_direction") or "").strip().upper()[:24] or None

    raw_sub_id = payload.get("active_call_submission_id")
    active_call_submission_id: Optional[int] = None
    if raw_sub_id not in (None, ""):
        try:
            parsed_sub = int(raw_sub_id)
            if parsed_sub > 0:
                active_call_submission_id = parsed_sub
        except (TypeError, ValueError):
            active_call_submission_id = None

    active_call_started_ts: Optional[float] = None
    raw_started = payload.get("active_call_started_ts")
    if raw_started not in (None, ""):
        try:
            val_ts = float(raw_started)
            if val_ts > 1_000_000_000_000:
                val_ts = val_ts / 1000.0
            if val_ts > 0:
                active_call_started_ts = val_ts
        except (TypeError, ValueError):
            active_call_started_ts = None

    if call_state == "READY":
        active_call_phone = None
        active_call_direction = None
        active_call_submission_id = None
        active_call_started_ts = None

    return {
        "phone_call_state": call_state,
        "battery_percent": battery_percent,
        "is_charging": is_charging,
        "network_type": network_type,
        "pending_upload_count": pending_upload_count,
        "permissions_ok": permissions_ok,
        "missing_permissions": missing_permissions,
        "recordings_folder_ok": recordings_folder_ok,
        "recordings_folder_name": recordings_folder_name,
        "active_call_phone": active_call_phone,
        "active_call_direction": active_call_direction,
        "active_call_submission_id": active_call_submission_id,
        "active_call_started_ts": active_call_started_ts,
        "updated_ts": float(now_epoch),
    }


def filter_other_submission_viewers(
    raw_viewers: Dict[str, Dict[str, Any]],
    current_user_id: int,
    now_epoch: float,
    ttl_seconds: int = 55,
) -> List[Dict[str, Any]]:
    """Return active other clerks currently viewing or calling on the same submission."""
    others: List[Dict[str, Any]] = []
    for uid_str, info in (raw_viewers or {}).items():
        try:
            uid = int(uid_str)
        except (TypeError, ValueError):
            continue
        if uid == int(current_user_id):
            continue
        if not isinstance(info, dict):
            continue
        updated_ts = float(info.get("updated_ts") or 0)
        if (now_epoch - updated_ts) > ttl_seconds:
            continue
        others.append(
            {
                "user_id": uid,
                "display_name": str(info.get("display_name") or f"Clerk #{uid}"),
                "state": str(info.get("state") or "viewing"),
                "seconds_ago": max(0, int(now_epoch - updated_ts)),
            }
        )
    others.sort(key=lambda item: (0 if item["state"] == "calling" else 1, item["display_name"]))
    return others


def evaluate_clerk_anomalies(snapshot: Dict[str, Any], now_epoch: float) -> List[Dict[str, str]]:
    """Evaluate all 6 real-time operational & quality anomaly rules for a single clerk."""
    alerts: List[Dict[str, str]] = []

    web_status = snapshot.get("web_status") or "OFFLINE"
    idle_seconds = int(snapshot.get("idle_seconds") or 0)
    is_paired = bool(snapshot.get("is_paired", False))
    phone_telemetry = snapshot.get("phone_telemetry") or {}
    phone_last_seen_ts = snapshot.get("phone_last_seen_ts")

    consecutive_missed = int(snapshot.get("consecutive_missed_calls") or 0)
    missed_in_window = int(snapshot.get("missed_incoming_calls") or 0)
    missing_audio_over_15s = int(snapshot.get("missing_audio_over_15s") or 0)
    last_3_completed_audio: List[bool] = list(snapshot.get("last_3_completed_has_audio") or [])
    fast_verifications = int(snapshot.get("fast_verifications_under_10s") or 0)
    short_completed_calls = int(snapshot.get("short_completed_calls_under_8s") or 0)
    recent_edits_15m = int(snapshot.get("recent_edits_15m") or 0)

    # 1. High Missed Incoming Calls
    if consecutive_missed >= 2 or missed_in_window >= 3:
        detail = (
            f"{consecutive_missed} consecutive missed incoming calls"
            if consecutive_missed >= 2
            else f"{missed_in_window} missed incoming calls in selected window"
        )
        alerts.append(
            {
                "code": "HIGH_MISSED_CALLS",
                "severity": "danger",
                "label": "High Missed Calls",
                "detail": detail,
            }
        )

    # 2. Missing Call Audio / Auto-Recorder Disabled
    zero_recent_3 = len(last_3_completed_audio) >= 3 and not any(last_3_completed_audio)
    if zero_recent_3 or missing_audio_over_15s >= 1:
        if zero_recent_3:
            detail = "0% audio attached across last 3 completed calls (check native auto-call recorder)"
        else:
            detail = f"{missing_audio_over_15s} completed call(s) (>=15s) missing audio recording"
        alerts.append(
            {
                "code": "MISSING_CALL_AUDIO",
                "severity": "danger",
                "label": "Missing Call Audio",
                "detail": detail,
            }
        )

    # 3. Rubber-Stamping / Suspiciously Short Verifications or Calls
    if fast_verifications >= 2 or short_completed_calls >= 2:
        parts = []
        if fast_verifications >= 2:
            parts.append(f"{fast_verifications} verifications in <{RUBBER_STAMP_DWELL_SECONDS}s")
        if short_completed_calls >= 2:
            parts.append(f"{short_completed_calls} completed calls <{SHORT_CALL_ALERT_SECONDS}s")
        alerts.append(
            {
                "code": "RUBBER_STAMPING",
                "severity": "warning",
                "label": "Fast Verify / Short Calls",
                "detail": " · ".join(parts),
            }
        )

    # 4. Working Unpaired
    if not is_paired and (web_status == "ACTIVE" or recent_edits_15m > 0):
        alerts.append(
            {
                "code": "WORKING_UNPAIRED",
                "severity": "warning",
                "label": "Working Unpaired",
                "detail": "Clerk is active on Apollo Web without a paired Companion Phone",
            }
        )

    # 5. Phone Health & Setup Integrity
    if is_paired:
        health_issues: List[str] = []
        battery = phone_telemetry.get("battery_percent")
        charging = bool(phone_telemetry.get("is_charging", False))
        if battery is not None and int(battery) < LOW_BATTERY_ALERT_PERCENT and not charging:
            health_issues.append(f"Low phone battery ({battery}%)")
        if phone_telemetry and phone_telemetry.get("recordings_folder_ok") is False:
            health_issues.append("Recordings folder unbound/unreadable")
        if phone_telemetry and phone_telemetry.get("permissions_ok") is False:
            missing = phone_telemetry.get("missing_permissions") or []
            suffix = f" ({', '.join(missing[:3])})" if missing else ""
            health_issues.append(f"Missing phone permissions{suffix}")
        if web_status == "ACTIVE" and phone_last_seen_ts:
            stale_sec = int(now_epoch - float(phone_last_seen_ts))
            if stale_sec > PHONE_STALE_ALERT_SECONDS:
                health_issues.append(f"Phone offline for {stale_sec // 60}m while clerk is active")

        if health_issues:
            is_critical = any(
                "folder" in msg.lower() or "permission" in msg.lower() or "battery" in msg.lower()
                for msg in health_issues
            )
            alerts.append(
                {
                    "code": "PHONE_HEALTH_ISSUE",
                    "severity": "danger" if is_critical else "warning",
                    "label": "Phone Health / Setup",
                    "detail": " · ".join(health_issues),
                }
            )

    # 6. Extended Idle Workstation
    if web_status == "IDLE" and idle_seconds >= EXTENDED_IDLE_ALERT_SECONDS:
        alerts.append(
            {
                "code": "EXTENDED_IDLE",
                "severity": "warning",
                "label": f"Idle {idle_seconds // 60}m",
                "detail": f"Logged into Apollo Web with no activity for {idle_seconds // 60} minutes",
            }
        )

    return alerts
