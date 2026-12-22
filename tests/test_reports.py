"""Tests for Module D (Evidence Management) and Module E (Report Generator & CLI)."""
from __future__ import annotations

import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from src.evidence import EvidenceStore, compute_sha256, normalize_classification, redact_text
from src.main import main as cli_main

REPO_ROOT = Path(__file__).resolve().parent.parent
FIXTURES_DIR = REPO_ROOT / "fixtures"


class EvidenceAndReportTests(unittest.TestCase):
    def test_sha256_classification_normalization_and_missing_file_rejection(self) -> None:
        self.assertEqual(normalize_classification("A"), "A")
        self.assertEqual(normalize_classification("B_REPRODUCED_OBSERVATION"), "B")
        self.assertEqual(normalize_classification("C_TECHNICAL_INFERENCE"), "C")
        self.assertEqual(normalize_classification("D"), "D")
        with self.assertRaises(ValueError):
            normalize_classification("Z_INVALID")

        with TemporaryDirectory() as tmp:
            sample = Path(tmp) / "artifact.txt"
            sample.write_text("bluemoon-sentinel-verification", encoding="utf-8")
            digest = compute_sha256(sample)
            self.assertEqual(len(digest), 64)

            store = EvidenceStore()
            item = store.register_file(sample, origin="unit_test", epistemic_category="B")
            self.assertEqual(item.sha256, digest)
            self.assertEqual(item.epistemic_category, "B")
            self.assertEqual(item.classification_meaning, "Independently corroborated evidence")

            with self.assertRaises(FileNotFoundError):
                store.register_file(Path(tmp) / "nonexistent.bin", origin="unit_test")

    def test_sensitive_data_redaction_preserves_windows_system_paths_and_accounts(self) -> None:
        raw = (
            "Path /Users/jdoe/secret.txt and C:\\Users\\Alice\\AppData\\Local "
            "run by CORP\\AliceSmith with token=supersecret123 Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload "
            "email alice@corp.example from C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe "
            "spawning C:\\Windows\\System32\\cmd.exe as NT AUTHORITY\\SYSTEM and LAB\\Analyst"
        )
        scrubbed = redact_text(raw)
        self.assertNotIn("jdoe", scrubbed)
        self.assertNotIn("AliceSmith", scrubbed)
        self.assertNotIn("supersecret123", scrubbed)
        self.assertNotIn("eyJhbGciOiJIUzI1NiJ9", scrubbed)
        self.assertNotIn("alice@corp.example", scrubbed)
        self.assertIn("/Users/[REDACTED_USER]/secret.txt", scrubbed)
        self.assertIn(r"C:\Users\[REDACTED_USER]\AppData\Local", scrubbed)
        self.assertIn(r"CORP\[REDACTED_USER]", scrubbed)
        self.assertIn("Bearer [REDACTED_SECRET]", scrubbed)
        self.assertIn(r"C:\Program Files\Google\Chrome\Application\chrome.exe", scrubbed)
        self.assertIn(r"C:\Windows\System32\cmd.exe", scrubbed)
        self.assertIn(r"NT AUTHORITY\SYSTEM", scrubbed)
        self.assertIn(r"LAB\Analyst", scrubbed)

    def test_full_cli_pipeline_generates_json_markdown_and_manifest(self) -> None:
        with TemporaryDirectory() as tmp:
            json_report = Path(tmp) / "report.json"
            md_report = Path(tmp) / "report.md"
            manifest = Path(tmp) / "manifest.json"

            rc = cli_main(
                [
                    "run",
                    "--telemetry",
                    str(FIXTURES_DIR / "synthetic_events.json"),
                    str(FIXTURES_DIR / "synthetic_events.xml"),
                    "--windows-inventory",
                    str(FIXTURES_DIR / "synthetic_windows_inventory.json"),
                    "--json-out",
                    str(json_report),
                    "--md-out",
                    str(md_report),
                    "--manifest-out",
                    str(manifest),
                ]
            )
            self.assertEqual(rc, 0)
            self.assertTrue(json_report.is_file())
            self.assertTrue(md_report.is_file())
            self.assertTrue(manifest.is_file())

            parsed = json.loads(json_report.read_text(encoding="utf-8"))
            self.assertEqual(parsed["schema"], "bluemoon-sentinel-security-report-v1")
            self.assertGreaterEqual(parsed["detection_summary"]["total_findings"], 4)
            self.assertEqual(len(parsed["patch_audit"]["chain_intersections"]), 2)
            self.assertEqual(len(parsed["evidence_manifest"]["items"]), 5)

            md_text = md_report.read_text(encoding="utf-8")
            self.assertIn("Three-CVE Chain Version Intersection", md_text)
            self.assertIn("Known Blind Spots", md_text)
            self.assertIn("Recommended Investigation Steps", md_text)
            self.assertIn("BM-DET-003", md_text)


if __name__ == "__main__":
    unittest.main()
