# -*- coding: utf-8 -*-
"""Helpers for extracting flagged checklist QA details and linking Critical Incident reports.

Kept free of Flask/SQLAlchemy imports at module level where possible so core formatting and
link sanitization can be unit-tested in isolation.
"""
from typing import Any, Dict, Iterable, List, Optional


def format_field_answer(field_def: Optional[Dict[str, Any]], raw_value: Any) -> str:
    """Format a submission field's value into a human-readable string (resolving select labels)."""
    if raw_value is None or raw_value == "" or raw_value == []:
        return ""

    if not isinstance(field_def, dict):
        return str(raw_value)

    field_type = field_def.get("type")
    options = field_def.get("options")

    if field_type == "select" and isinstance(options, dict):
        value_to_label = {v: k for k, v in options.items()}
        if raw_value in value_to_label:
            return f"{value_to_label[raw_value]} ({raw_value})"
        try:
            int_val = int(raw_value)
            if int_val in value_to_label:
                return f"{value_to_label[int_val]} ({int_val})"
        except (TypeError, ValueError):
            pass
        return str(raw_value)

    if field_type == "multiselect" and isinstance(options, dict) and isinstance(raw_value, (list, tuple)):
        value_to_label = {v: k for k, v in options.items()}
        parts = []
        for item in raw_value:
            label = value_to_label.get(item)
            if label is None:
                try:
                    label = value_to_label.get(int(item))
                except (TypeError, ValueError):
                    label = None
            parts.append(f"{label} ({item})" if label is not None else str(item))
        return ", ".join(parts)

    return str(raw_value)


def build_flag_entry(
    check: Dict[str, Any],
    used_tags: Iterable[str],
    fields_by_tag: Dict[str, Dict[str, Any]],
    submission_data: Optional[Dict[str, Any]],
    incident_form_id: Optional[int] = None,
) -> Dict[str, Any]:
    """Build a JSON-serializable flag descriptor for one FLAGGED QA check."""
    data = submission_data or {}
    tags_payload: List[Dict[str, Any]] = []

    for tag in sorted(set(used_tags or [])):
        field_def = fields_by_tag.get(tag) or {}
        raw_val = data.get(tag)
        tags_payload.append(
            {
                "tag": str(tag),
                "question": str(field_def.get("description") or tag),
                "value": raw_val,
                "answer": format_field_answer(field_def, raw_val),
            }
        )

    return {
        "check_name": str(check.get("name") or ""),
        "description": str(check.get("description") or ""),
        "incident_form_id": int(incident_form_id) if incident_form_id is not None else None,
        "tags": tags_payload,
    }


def sanitize_linked_flag(raw_link: Any) -> Optional[Dict[str, Any]]:
    """Validate and normalize ``linked_flag`` metadata sent with a Critical Incident submission."""
    if not isinstance(raw_link, dict):
        return None

    raw_form_id = raw_link.get("checklist_form_id")
    check_name = raw_link.get("qa_check_name")

    try:
        checklist_form_id = int(raw_form_id)
    except (TypeError, ValueError):
        return None

    if checklist_form_id <= 0 or not isinstance(check_name, str) or not check_name.strip():
        return None

    sub_uuid = raw_link.get("checklist_submission_uuid")
    clean_uuid = str(sub_uuid).strip() if isinstance(sub_uuid, str) and sub_uuid.strip() else None

    description = raw_link.get("qa_description")
    clean_desc = str(description).strip() if isinstance(description, str) else ""

    raw_tags = raw_link.get("tags")
    clean_tags: List[str] = []
    if isinstance(raw_tags, list):
        for item in raw_tags:
            if isinstance(item, str) and item.strip():
                clean_tags.append(item.strip())
            elif isinstance(item, dict) and isinstance(item.get("tag"), str) and item["tag"].strip():
                clean_tags.append(item["tag"].strip())

    return {
        "checklist_form_id": checklist_form_id,
        "checklist_submission_uuid": clean_uuid,
        "qa_check_name": check_name.strip(),
        "qa_description": clean_desc,
        "tags": clean_tags,
    }


def same_linked_flag(link_a: Optional[Dict[str, Any]], link_b: Optional[Dict[str, Any]]) -> bool:
    """Return True if two ``linked_flag`` dicts refer to the same checklist submission & QA check."""
    if not isinstance(link_a, dict) or not isinstance(link_b, dict):
        return False

    if link_a.get("qa_check_name") != link_b.get("qa_check_name"):
        return False

    if link_a.get("checklist_form_id") != link_b.get("checklist_form_id"):
        return False

    uuid_a = link_a.get("checklist_submission_uuid")
    uuid_b = link_b.get("checklist_submission_uuid")
    if uuid_a and uuid_b and uuid_a != uuid_b:
        return False

    return True
