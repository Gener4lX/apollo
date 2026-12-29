# -*- coding: utf-8 -*-
"""Unit tests for real-time clerk monitoring rules, presence classification, and collision filtering."""

from datetime import datetime
import unittest

from monitoring_rules import (
    classify_web_presence,
    compute_local_day_start_naive_utc,
    evaluate_clerk_anomalies,
    extract_choice_code,
    filter_other_submission_viewers,
    format_active_work_duration,
    merge_clerk_tabs,
    sanitize_phone_telemetry_payload,
    sanitize_tab_descriptor,
)


class ClerkMonitoringRulesTestCase(unittest.TestCase):
    def test_classify_web_presence(self):
        now = 1_000_000.0
        self.assertEqual(classify_web_presence(now, None, None), ("OFFLINE", 0))
        self.assertEqual(classify_web_presence(now, now - 90, now - 90), ("OFFLINE", 0))
        self.assertEqual(classify_web_presence(now, now - 10, now - 25), ("ACTIVE", 25))
        self.assertEqual(classify_web_presence(now, now - 10, now - 180), ("IDLE", 180))

    def test_format_active_work_duration(self):
        self.assertEqual(format_active_work_duration(0), "0m")
        self.assertEqual(format_active_work_duration(45), "45s")
        self.assertEqual(format_active_work_duration(900), "15m")
        self.assertEqual(format_active_work_duration(8040), "2h 14m")

    def test_sanitize_phone_telemetry_payload(self):
        now = 1_700_000_000.0
        ready = sanitize_phone_telemetry_payload(
            {
                "phone_call_state": "READY",
                "battery_percent": 82,
                "is_charging": True,
                "network_type": "wifi",
                "pending_upload_count": 2,
                "permissions_ok": False,
                "missing_permissions": ["OVERLAY"],
                "recordings_folder_ok": False,
                "active_call_phone": "+251911223344",
            },
            now,
        )
        self.assertEqual(ready["phone_call_state"], "READY")
        self.assertEqual(ready["battery_percent"], 82)
        self.assertTrue(ready["is_charging"])
        self.assertEqual(ready["network_type"], "WIFI")
        self.assertIsNone(ready["active_call_phone"])

        on_call = sanitize_phone_telemetry_payload(
            {
                "phone_call_state": "on_call",
                "active_call_phone": "+251911223344",
                "active_call_direction": "incoming",
                "active_call_submission_id": "14822",
                "active_call_started_ts": 1_700_000_000_000,  # ms epoch auto-converted
            },
            now,
        )
        self.assertEqual(on_call["phone_call_state"], "ON_CALL")
        self.assertEqual(on_call["active_call_direction"], "INCOMING")
        self.assertEqual(on_call["active_call_submission_id"], 14822)
        self.assertEqual(on_call["active_call_started_ts"], 1_700_000_000.0)

        direct_out = sanitize_phone_telemetry_payload(
            {
                "phone_call_state": "ON_CALL",
                "active_call_phone": "0911998877",
                "active_call_direction": "OUTGOING_DIRECT",
                "active_call_started_ts": 1_700_000_010,
            },
            now,
        )
        self.assertEqual(direct_out["phone_call_state"], "ON_CALL")
        self.assertEqual(direct_out["active_call_direction"], "OUTGOING_DIRECT")
        self.assertEqual(direct_out["active_call_phone"], "0911998877")

        hidden_ringing = sanitize_phone_telemetry_payload(
            {
                "phone_call_state": "RINGING_INCOMING",
                "active_call_phone": "Unknown",
            },
            now,
        )
        self.assertEqual(hidden_ringing["phone_call_state"], "RINGING_INCOMING")
        self.assertEqual(hidden_ringing["active_call_direction"], "INCOMING")
        self.assertIsNone(hidden_ringing["active_call_phone"])

    def test_filter_other_submission_viewers(self):
        now = 5_000.0
        raw = {
            "10": {"display_name": "Self Clerk", "state": "viewing", "updated_ts": 4_995},
            "11": {"display_name": "Abebe Kebede", "state": "viewing", "updated_ts": 4_980},
            "12": {"display_name": "Sara Tadesse", "state": "calling", "updated_ts": 4_990},
            "13": {"display_name": "Stale Clerk", "state": "viewing", "updated_ts": 4_800},
        }
        others = filter_other_submission_viewers(raw, current_user_id=10, now_epoch=now, ttl_seconds=55)
        self.assertEqual([o["user_id"] for o in others], [12, 11])
        self.assertEqual(others[0]["state"], "calling")

    def test_evaluate_all_six_anomaly_rules(self):
        now = 10_000.0

        # Healthy paired clerk -> zero anomalies
        clean = evaluate_clerk_anomalies(
            {
                "web_status": "ACTIVE",
                "idle_seconds": 10,
                "is_paired": True,
                "phone_telemetry": {
                    "battery_percent": 75,
                    "is_charging": False,
                    "recordings_folder_ok": True,
                    "permissions_ok": True,
                },
                "phone_last_seen_ts": now - 20,
                "consecutive_missed_calls": 0,
                "missed_incoming_calls": 0,
                "missing_audio_over_15s": 0,
                "last_3_completed_has_audio": [True, True, True],
                "fast_verifications_under_10s": 0,
                "short_completed_calls_under_8s": 0,
                "recent_edits_15m": 4,
            },
            now,
        )
        self.assertEqual(clean, [])

        # Unpaired active clerk + fast verify + missed calls + missing audio
        flagged_unpaired = evaluate_clerk_anomalies(
            {
                "web_status": "ACTIVE",
                "idle_seconds": 5,
                "is_paired": False,
                "consecutive_missed_calls": 2,
                "missed_incoming_calls": 2,
                "missing_audio_over_15s": 0,
                "last_3_completed_has_audio": [False, False, False],
                "fast_verifications_under_10s": 3,
                "short_completed_calls_under_8s": 0,
                "recent_edits_15m": 3,
            },
            now,
        )
        codes = {a["code"] for a in flagged_unpaired}
        self.assertEqual(
            codes,
            {"HIGH_MISSED_CALLS", "MISSING_CALL_AUDIO", "RUBBER_STAMPING", "WORKING_UNPAIRED"},
        )

        # Paired clerk with low battery + unbound folder + extended idle
        flagged_phone_and_idle = evaluate_clerk_anomalies(
            {
                "web_status": "IDLE",
                "idle_seconds": 1200,
                "is_paired": True,
                "phone_telemetry": {
                    "battery_percent": 11,
                    "is_charging": False,
                    "recordings_folder_ok": False,
                    "permissions_ok": False,
                    "missing_permissions": ["READ_CALL_LOG"],
                },
                "phone_last_seen_ts": now - 30,
            },
            now,
        )
        codes2 = {a["code"] for a in flagged_phone_and_idle}
        self.assertEqual(codes2, {"PHONE_HEALTH_ISSUE", "EXTENDED_IDLE"})

    def test_extract_choice_code(self):
        class FakeChoice:
            def __init__(self, code, label):
                self.code = code
                self.value = label

            def __str__(self):
                return self.value

        self.assertEqual(extract_choice_code(None), "")
        self.assertEqual(extract_choice_code("4"), "4")
        self.assertEqual(extract_choice_code(FakeChoice("4", "Confirmed")), "4")
        self.assertEqual(extract_choice_code(FakeChoice("", "Unconfirmed")), "")

    def test_addis_ababa_day_boundary(self):
        # 22:30 UTC on Dec 25 is 01:30 AM Dec 26 in Addis Ababa (UTC+3)
        utc_late_evening = datetime(2026, 12, 25, 22, 30, 0)
        day_start_utc, local_day = compute_local_day_start_naive_utc(utc_late_evening, "Africa/Addis_Ababa")
        self.assertEqual(local_day, "2026-12-26")
        self.assertEqual(day_start_utc, datetime(2026, 12, 25, 21, 0, 0))

        # Default "UTC" setting also resolves to Addis Ababa per deployment requirement
        day_start_default, local_day_default = compute_local_day_start_naive_utc(utc_late_evening, "UTC")
        self.assertEqual(local_day_default, "2026-12-26")
        self.assertEqual(day_start_default, datetime(2026, 12, 25, 21, 0, 0))

    def test_multi_tab_sanitization_and_merge(self):
        now = 50_000.0
        # List page with a form_id must NOT treat form_id or submission_id as a submission
        list_tab = sanitize_tab_descriptor(
            {
                "tab_id": "t_list",
                "page_kind": "submission_list",
                "page_path": "/submissions/3",
                "submission_id": 3,  # ignored because page_kind != "submission"
                "form_id": 3,
                "focused": False,
                "idle_seconds": 300,
            },
            now,
        )
        self.assertIsNone(list_tab["submission_id"])
        self.assertEqual(list_tab["form_id"], 3)

        sub_tab_active = sanitize_tab_descriptor(
            {
                "tab_id": "t_sub1",
                "page_kind": "submission",
                "page_path": "/submission/14822",
                "submission_id": 14822,
                "form_id": 3,
                "focused": True,
                "idle_seconds": 8,
            },
            now,
        )
        sub_tab_bg = sanitize_tab_descriptor(
            {
                "tab_id": "t_sub2",
                "page_kind": "submission",
                "page_path": "/submission/14900",
                "submission_id": 14900,
                "focused": False,
                "idle_seconds": 240,
            },
            now,
        )
        stale_tab = dict(sub_tab_bg, tab_id="t_stale", submission_id=99999, updated_ts=now - 120)

        merged = merge_clerk_tabs(
            {
                "t_list": list_tab,
                "t_sub1": sub_tab_active,
                "t_sub2": sub_tab_bg,
                "t_stale": stale_tab,
            },
            now,
        )
        self.assertEqual(merged["web_status"], "ACTIVE")
        self.assertEqual(merged["idle_seconds"], 8)
        self.assertEqual(merged["tab_count"], 3)  # stale tab pruned
        self.assertEqual(merged["primary_tab"]["tab_id"], "t_sub1")
        self.assertEqual(merged["open_submission_ids"], [14822, 14900])


if __name__ == "__main__":
    unittest.main()
