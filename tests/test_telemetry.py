"""Tests for Module B — Telemetry parsing and lineage summarization."""
from __future__ import annotations

import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from src.telemetry import (
    MAX_TELEMETRY_BYTES,
    format_investigation_table,
    load_telemetry_file,
    parse_sysmon_xml,
    parse_utc_timestamp,
    summarize_telemetry,
    windows_basename,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
FIXTURES_DIR = REPO_ROOT / "fixtures"


class TelemetryParsingTests(unittest.TestCase):
    def test_windows_and_posix_basename_normalization(self) -> None:
        self.assertEqual(windows_basename(r"C:\Windows\System32\cmd.exe"), "cmd.exe")
        self.assertEqual(windows_basename("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"), "google chrome")
        self.assertEqual(windows_basename(""), "")

    def test_timestamp_formats_parsed_to_utc(self) -> None:
        iso_dt = parse_utc_timestamp("2026-09-02T09:16:22Z")
        sysmon_dt = parse_utc_timestamp("2026-09-02 09:16:22.000")
        self.assertIsNotNone(iso_dt)
        self.assertEqual(iso_dt, sysmon_dt)
        self.assertIsNone(parse_utc_timestamp("not-a-timestamp"))

    def test_load_synthetic_json_fixture(self) -> None:
        events = load_telemetry_file(FIXTURES_DIR / "synthetic_events.json")
        self.assertEqual(len(events), 6)
        self.assertEqual(events[0].source_format, "json")
        summary = summarize_telemetry(events, source_path="synthetic_events.json")
        self.assertEqual(summary.process_creation_events, 6)
        self.assertEqual(len(summary.browser_child_relationships), 4)
        self.assertEqual(len(summary.suspicious_parent_child_pairs), 2)
        rendered = format_investigation_table(summary)
        self.assertIn("synthetic_events.json", rendered)
        self.assertIn("whoami.exe", rendered)

    def test_load_synthetic_xml_fixture(self) -> None:
        events = load_telemetry_file(FIXTURES_DIR / "synthetic_events.xml")
        self.assertEqual(len(events), 2)
        self.assertEqual(events[0].source_format, "xml")
        self.assertEqual(events[1].image_name, "curl.exe")
        self.assertEqual(events[1].parent_image_name, "msedge.exe")

    def test_ndjson_loading_and_empty_file(self) -> None:
        with TemporaryDirectory() as tmp:
            ndjson_path = Path(tmp) / "sample.ndjson"
            row = {"timestamp_utc": "2026-09-01T10:00:00Z", "image": "cmd.exe", "parent_image": "chrome.exe"}
            ndjson_path.write_text(json.dumps(row) + "\n\n" + json.dumps(row) + "\n", encoding="utf-8")
            loaded = load_telemetry_file(ndjson_path)
            self.assertEqual(len(loaded), 2)
            self.assertEqual(loaded[0].source_format, "ndjson")

            empty_path = Path(tmp) / "empty.json"
            empty_path.write_text("   \n", encoding="utf-8")
            self.assertEqual(load_telemetry_file(empty_path), [])

    def test_rejects_oversized_telemetry_file(self) -> None:
        with TemporaryDirectory() as tmp:
            big_path = Path(tmp) / "oversized.ndjson"
            with big_path.open("wb") as fh:
                fh.truncate(MAX_TELEMETRY_BYTES + 1)
            with self.assertRaises(ValueError):
                load_telemetry_file(big_path)

    def test_rejects_xml_doctype_and_entity_even_past_4kb_padding(self) -> None:
        unsafe_xml = '<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe "test">]><Events></Events>'
        with self.assertRaises(ValueError):
            parse_sysmon_xml(unsafe_xml)

        padded_unsafe_xml = '<?xml version="1.0"?>' + ("<!-- pad -->" * 600) + '<!DOCTYPE foo><Events></Events>'
        self.assertGreater(len(padded_unsafe_xml), 4096)
        with self.assertRaises(ValueError):
            parse_sysmon_xml(padded_unsafe_xml)

    def test_rejects_malformed_json_and_xml(self) -> None:
        with TemporaryDirectory() as tmp:
            bad_json = Path(tmp) / "bad.ndjson"
            bad_json.write_text("{unclosed", encoding="utf-8")
            with self.assertRaises(ValueError):
                load_telemetry_file(bad_json)

            bad_xml = Path(tmp) / "bad.xml"
            bad_xml.write_text("<Events><Event></Events>", encoding="utf-8")
            with self.assertRaises(ValueError):
                load_telemetry_file(bad_xml)


if __name__ == "__main__":
    unittest.main()
