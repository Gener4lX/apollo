# -*- coding: utf-8 -*-
"""Pure helper utilities for companion device pairing, call metadata, and audio streaming."""

from __future__ import annotations

import hashlib
import os
import re
import secrets
from datetime import datetime, timezone
from typing import Optional, Tuple

ALLOWED_AUDIO_EXTENSIONS = {
    ".m4a",
    ".mp3",
    ".amr",
    ".wav",
    ".aac",
    ".3gp",
    ".ogg",
}

AUDIO_CONTENT_TYPES = {
    ".m4a": "audio/mp4",
    ".mp3": "audio/mpeg",
    ".amr": "audio/amr",
    ".wav": "audio/wav",
    ".aac": "audio/aac",
    ".3gp": "audio/3gpp",
    ".ogg": "audio/ogg",
}

ALLOWED_MIME_PREFIXES = (
    "audio/",
    "video/3gpp",
    "video/3gpp2",
    "video/mp4",
    "application/ogg",
    "application/octet-stream",
)

VALID_CALL_STATUSES = {"INITIATED", "COMPLETED", "NO_ANSWER", "FAILED", "MISSED"}
VALID_CALL_DIRECTIONS = {"OUTGOING_WEB", "OUTGOING_DIRECT", "INCOMING"}

_DIAL_CLEAN_RE = re.compile(r"[^\d+]")
_BYTE_RANGE_RE = re.compile(r"^bytes=(\d*)-(\d*)$")


def generate_secret_token(nbytes: int = 36) -> str:
    """Return a URL-safe cryptographically strong random token."""
    return secrets.token_urlsafe(nbytes)


def hash_token(raw_token: str) -> str:
    """Return the SHA-256 hex digest of a raw token."""
    if not raw_token or not isinstance(raw_token, str):
        raise ValueError("Token must be a non-empty string")
    return hashlib.sha256(raw_token.strip().encode("utf-8")).hexdigest()


def normalize_dial_phone(raw_phone: Optional[str]) -> str:
    """Clean a phone number while keeping digits and an optional leading '+'."""
    if not raw_phone:
        raise ValueError("Phone number is required")
    cleaned = _DIAL_CLEAN_RE.sub("", str(raw_phone).strip())
    if cleaned.startswith("+"):
        digits_only = re.sub(r"\D", "", cleaned[1:])
        normalized = f"+{digits_only}"
    else:
        digits_only = re.sub(r"\D", "", cleaned)
        normalized = digits_only

    if len(digits_only) < 3:
        raise ValueError("Phone number is too short")
    return normalized


def normalize_incoming_caller_phone(raw_phone: Optional[str]) -> str:
    """Normalize an incoming caller ID; preserves 'Unknown' if cellular caller ID was withheld."""
    if not raw_phone:
        return "Unknown"
    text = str(raw_phone).strip()
    if not text or text.lower() in ("unknown", "private", "restricted", "anonymous", "-1", "-2"):
        return "Unknown"
    cleaned = _DIAL_CLEAN_RE.sub("", text)
    if cleaned.startswith("+"):
        digits_only = re.sub(r"\D", "", cleaned[1:])
        return f"+{digits_only}" if digits_only else "Unknown"
    digits_only = re.sub(r"\D", "", cleaned)
    return digits_only if digits_only else "Unknown"


def trailing_phone_key(raw_phone: Optional[str], length: int = 9) -> str:
    """Extract trailing 9 digits for Ethiopian phone matching (+2519..., 09..., +2517..., 07...)."""
    if not raw_phone:
        return ""
    digits = re.sub(r"\D", "", str(raw_phone))
    if len(digits) >= length:
        return digits[-length:]
    return ""


def validate_call_direction(raw_direction: Optional[str], default: str = "INCOMING") -> str:
    """Normalize and validate call_direction ('INCOMING', 'OUTGOING_WEB', or 'OUTGOING_DIRECT')."""
    if not raw_direction:
        return default
    normalized = str(raw_direction).strip().upper()
    if normalized == "OUTGOING":
        normalized = "OUTGOING_WEB"
    elif normalized in ("OUTGOING_PHONE", "DIRECT_OUTGOING"):
        normalized = "OUTGOING_DIRECT"
    elif normalized == "MISSED":
        normalized = "INCOMING"
    if normalized not in VALID_CALL_DIRECTIONS:
        raise ValueError(
            f"Unsupported call_direction '{raw_direction}'. Expected one of {sorted(VALID_CALL_DIRECTIONS)}"
        )
    return normalized


def validate_call_status(raw_status: Optional[str]) -> str:
    """Normalize and validate a call status code."""
    if not raw_status:
        raise ValueError("call_status is required")
    normalized = str(raw_status).strip().upper()
    if normalized not in VALID_CALL_STATUSES:
        raise ValueError(f"Unsupported call_status '{raw_status}'. Expected one of {sorted(VALID_CALL_STATUSES)}")
    return normalized


def validate_audio_filename(filename: Optional[str], mimetype: Optional[str] = None) -> Tuple[str, str]:
    """Validate an uploaded call recording filename and optional MIME type.

    Returns ``(extension, canonical_content_type)``.
    """
    if not filename:
        raise ValueError("Audio filename is missing")
    _, ext = os.path.splitext(filename.strip())
    ext = ext.lower()
    if ext not in ALLOWED_AUDIO_EXTENSIONS:
        allowed = ", ".join(sorted(ALLOWED_AUDIO_EXTENSIONS))
        raise ValueError(f"Unsupported audio file extension '{ext or '(none)'}'. Allowed: {allowed}")

    if mimetype:
        lowered_mime = mimetype.strip().lower().split(";", 1)[0].strip()
        if lowered_mime and not any(lowered_mime.startswith(prefix) for prefix in ALLOWED_MIME_PREFIXES):
            raise ValueError(f"Unsupported audio MIME type '{lowered_mime}'")

    return ext, AUDIO_CONTENT_TYPES[ext]


def format_duration(seconds: Optional[int]) -> str:
    """Format duration in seconds into '03m 42s' (or '01h 03m 42s' if >= 1 hour)."""
    if seconds is None:
        return "-"
    try:
        total = max(0, int(seconds))
    except (TypeError, ValueError):
        return "-"

    hours, rem = divmod(total, 3600)
    minutes, secs = divmod(rem, 60)
    if hours > 0:
        return f"{hours:02d}h {minutes:02d}m {secs:02d}s"
    return f"{minutes:02d}m {secs:02d}s"


def parse_iso_or_epoch_timestamp(raw_value) -> Optional[datetime]:
    """Parse an ISO-8601 string or epoch seconds/milliseconds into a naive UTC datetime."""
    if raw_value is None:
        return None
    text = str(raw_value).strip()
    if not text:
        return None

    # Numeric epoch seconds or milliseconds
    if re.fullmatch(r"\d+(\.\d+)?", text):
        numeric = float(text)
        # Values above 1e11 are epoch milliseconds
        if numeric > 1e11:
            numeric = numeric / 1000.0
        return datetime.fromtimestamp(numeric, tz=timezone.utc).replace(tzinfo=None)

    iso_text = text[:-1] + "+00:00" if text.endswith(("Z", "z")) else text
    parsed = datetime.fromisoformat(iso_text)
    if parsed.tzinfo is not None:
        return parsed.astimezone(timezone.utc).replace(tzinfo=None)
    return parsed


def parse_byte_range(range_header: Optional[str], file_size: int) -> Optional[Tuple[int, int]]:
    """Parse an HTTP Range header ('bytes=start-end') for a file of ``file_size`` bytes.

    Returns ``None`` if no Range header is present, ``(start, end)`` inclusive when valid,
    or raises ``ValueError`` when the range is malformed or unsatisfiable (HTTP 416).
    """
    if not range_header:
        return None
    header = range_header.strip()
    if not header:
        return None

    if file_size <= 0:
        raise ValueError("Cannot satisfy byte range on empty file")

    match = _BYTE_RANGE_RE.match(header)
    if not match:
        raise ValueError(f"Unsupported Range header: {range_header}")

    start_str, end_str = match.group(1), match.group(2)
    if not start_str and not end_str:
        raise ValueError("Empty byte range")

    if not start_str:
        # Suffix byte-range-spec: bytes=-500 (last 500 bytes)
        suffix_length = int(end_str)
        if suffix_length <= 0:
            raise ValueError("Invalid suffix byte range")
        start = max(0, file_size - suffix_length)
        end = file_size - 1
        return start, end

    start = int(start_str)
    end = int(end_str) if end_str else file_size - 1

    if start >= file_size or start < 0 or end < start:
        raise ValueError("Byte range out of bounds")

    end = min(end, file_size - 1)
    return start, end
