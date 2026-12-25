# -*- coding: utf-8 -*-
"""Unit tests for pure companion call & audio streaming helpers."""

import unittest
from datetime import datetime

from helpers import (
    format_duration,
    generate_secret_token,
    hash_token,
    normalize_dial_phone,
    normalize_incoming_caller_phone,
    parse_byte_range,
    parse_iso_or_epoch_timestamp,
    trailing_phone_key,
    validate_audio_filename,
    validate_call_direction,
    validate_call_status,
)


class CallHelpersTestCase(unittest.TestCase):
    def test_token_generation_and_hashing(self):
        tok = generate_secret_token(32)
        self.assertTrue(len(tok) >= 32)
        digest = hash_token(tok)
        self.assertEqual(len(digest), 64)
        self.assertEqual(digest, hash_token(f"  {tok}  "))
        with self.assertRaises(ValueError):
            hash_token("")

    def test_normalize_dial_phone(self):
        self.assertEqual(normalize_dial_phone("+251 911-223-344"), "+251911223344")
        self.assertEqual(normalize_dial_phone("0911 22 33 44"), "0911223344")
        with self.assertRaises(ValueError):
            normalize_dial_phone("")
        with self.assertRaises(ValueError):
            normalize_dial_phone("12")

    def test_validate_call_status(self):
        self.assertEqual(validate_call_status("completed"), "COMPLETED")
        self.assertEqual(validate_call_status(" NO_ANSWER "), "NO_ANSWER")
        self.assertEqual(validate_call_status("FAILED"), "FAILED")
        self.assertEqual(validate_call_status("INITIATED"), "INITIATED")
        self.assertEqual(validate_call_status("missed"), "MISSED")
        with self.assertRaises(ValueError):
            validate_call_status("UNKNOWN")

    def test_incoming_phone_and_direction_helpers(self):
        self.assertEqual(normalize_incoming_caller_phone("+251 911-223-344"), "+251911223344")
        self.assertEqual(normalize_incoming_caller_phone("0711 22 33 44"), "0711223344")
        self.assertEqual(normalize_incoming_caller_phone(""), "Unknown")
        self.assertEqual(normalize_incoming_caller_phone("PRIVATE"), "Unknown")

        self.assertEqual(trailing_phone_key("+251911223344"), "911223344")
        self.assertEqual(trailing_phone_key("0911223344"), "911223344")
        self.assertEqual(trailing_phone_key("+251712345678"), "712345678")
        self.assertEqual(trailing_phone_key("0712345678"), "712345678")
        self.assertEqual(trailing_phone_key("Unknown"), "")

        self.assertEqual(validate_call_direction("incoming"), "INCOMING")
        self.assertEqual(validate_call_direction("OUTGOING_WEB"), "OUTGOING_WEB")
        self.assertEqual(validate_call_direction("missed"), "INCOMING")
        with self.assertRaises(ValueError):
            validate_call_direction("INVALID_DIR")

    def test_validate_audio_filename(self):
        for ext, expected_mime in [
            (".m4a", "audio/mp4"),
            (".mp3", "audio/mpeg"),
            (".amr", "audio/amr"),
            (".wav", "audio/wav"),
            (".aac", "audio/aac"),
            (".3gp", "audio/3gpp"),
            (".ogg", "audio/ogg"),
        ]:
            parsed_ext, mime = validate_audio_filename(f"Call_Recording_0911{ext.upper()}", "audio/*")
            self.assertEqual(parsed_ext, ext)
            self.assertEqual(mime, expected_mime)

        # Android 3gp recordings sometimes report video/3gpp
        self.assertEqual(validate_audio_filename("rec.3gp", "video/3gpp"), (".3gp", "audio/3gpp"))

        with self.assertRaises(ValueError):
            validate_audio_filename("malicious.exe", "application/octet-stream")
        with self.assertRaises(ValueError):
            validate_audio_filename("fake.mp3", "text/html")

    def test_format_duration(self):
        self.assertEqual(format_duration(None), "-")
        self.assertEqual(format_duration(0), "00m 00s")
        self.assertEqual(format_duration(222), "03m 42s")
        self.assertEqual(format_duration(3661), "01h 01m 01s")

    def test_parse_iso_or_epoch_timestamp(self):
        dt_z = parse_iso_or_epoch_timestamp("2026-12-24T13:45:10Z")
        self.assertEqual(dt_z, datetime(2026, 12, 24, 13, 45, 10))

        dt_offset = parse_iso_or_epoch_timestamp("2026-12-24T16:45:10+03:00")
        self.assertEqual(dt_offset, datetime(2026, 12, 24, 13, 45, 10))

        dt_ms = parse_iso_or_epoch_timestamp("1735047910000")
        self.assertIsInstance(dt_ms, datetime)
        self.assertIsNone(parse_iso_or_epoch_timestamp(""))

    def test_parse_byte_range(self):
        self.assertIsNone(parse_byte_range(None, 1000))
        self.assertEqual(parse_byte_range("bytes=0-499", 1000), (0, 499))
        self.assertEqual(parse_byte_range("bytes=500-", 1000), (500, 999))
        self.assertEqual(parse_byte_range("bytes=500-2500", 1000), (500, 999))
        self.assertEqual(parse_byte_range("bytes=-200", 1000), (800, 999))

        with self.assertRaises(ValueError):
            parse_byte_range("bytes=1000-1200", 1000)
        with self.assertRaises(ValueError):
            parse_byte_range("bytes=500-200", 1000)
        with self.assertRaises(ValueError):
            parse_byte_range("items=0-5", 1000)


if __name__ == "__main__":
    unittest.main()
