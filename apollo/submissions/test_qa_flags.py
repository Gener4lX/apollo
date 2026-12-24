# -*- coding: utf-8 -*-
import unittest

try:
    from apollo.submissions.qa_flags import (
        build_flag_entry,
        format_field_answer,
        same_linked_flag,
        sanitize_linked_flag,
    )
except ModuleNotFoundError:
    from qa_flags import (  # type: ignore[no-redef]
        build_flag_entry,
        format_field_answer,
        same_linked_flag,
        sanitize_linked_flag,
    )


class TestFormatFieldAnswer(unittest.TestCase):
    def test_select_option_resolves_label(self):
        field = {"tag": "AA", "type": "select", "options": {"Yes": 1, "No": 2}}
        self.assertEqual(format_field_answer(field, 2), "No (2)")
        self.assertEqual(format_field_answer(field, "1"), "Yes (1)")

    def test_multiselect_resolves_labels(self):
        field = {"tag": "AB", "type": "multiselect", "options": {"Police": 1, "Party Agent": 2, "Media": 3}}
        self.assertEqual(format_field_answer(field, [1, 3]), "Police (1), Media (3)")

    def test_empty_values(self):
        field = {"tag": "AC", "type": "integer"}
        for val in (None, "", []):
            self.assertEqual(format_field_answer(field, val), "")
        self.assertEqual(format_field_answer(field, 0), "0")


class TestBuildFlagEntry(unittest.TestCase):
    def test_builds_sorted_tag_details(self):
        check = {"name": "chk_open_late", "description": "Station opened late"}
        fields_by_tag = {
            "AB": {"tag": "AB", "description": "Minutes late", "type": "integer"},
            "AA": {"tag": "AA", "description": "Opened on time?", "type": "select", "options": {"Yes": 1, "No": 2}},
        }
        entry = build_flag_entry(check, {"AB", "AA"}, fields_by_tag, {"AA": 2, "AB": 45}, incident_form_id=7)
        self.assertEqual(entry["check_name"], "chk_open_late")
        self.assertEqual(entry["description"], "Station opened late")
        self.assertEqual(entry["incident_form_id"], 7)
        self.assertEqual([t["tag"] for t in entry["tags"]], ["AA", "AB"])
        self.assertEqual(entry["tags"][0]["answer"], "No (2)")
        self.assertEqual(entry["tags"][1]["answer"], "45")


class TestSanitizeLinkedFlag(unittest.TestCase):
    def test_valid_payload(self):
        clean = sanitize_linked_flag(
            {
                "checklist_form_id": "12",
                "checklist_submission_uuid": " 1111-2222 ",
                "qa_check_name": " chk_01 ",
                "qa_description": " Missing seal ",
                "tags": ["AA", {"tag": "AB"}, ""],
            }
        )
        self.assertEqual(
            clean,
            {
                "checklist_form_id": 12,
                "checklist_submission_uuid": "1111-2222",
                "qa_check_name": "chk_01",
                "qa_description": "Missing seal",
                "tags": ["AA", "AB"],
            },
        )

    def test_rejects_invalid_payloads(self):
        for bad in (None, "str", {}, {"checklist_form_id": 0, "qa_check_name": "a"}, {"checklist_form_id": 3}):
            self.assertIsNone(sanitize_linked_flag(bad))

    def test_same_linked_flag(self):
        a = {"checklist_form_id": 12, "checklist_submission_uuid": "u1", "qa_check_name": "chk_01"}
        b = {"checklist_form_id": 12, "checklist_submission_uuid": "u1", "qa_check_name": "chk_01"}
        c = {"checklist_form_id": 12, "checklist_submission_uuid": None, "qa_check_name": "chk_01"}
        d = {"checklist_form_id": 12, "checklist_submission_uuid": "u2", "qa_check_name": "chk_01"}
        e = {"checklist_form_id": 12, "checklist_submission_uuid": "u1", "qa_check_name": "chk_02"}
        self.assertTrue(same_linked_flag(a, b))
        self.assertTrue(same_linked_flag(a, c))
        self.assertFalse(same_linked_flag(a, d))
        self.assertFalse(same_linked_flag(a, e))


if __name__ == "__main__":
    unittest.main()
