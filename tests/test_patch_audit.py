"""Tests for Module A — Environment and Patch Auditor."""
from __future__ import annotations

from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import MagicMock, patch

from src.patch_audit import (
    BrowserRecord,
    audit_windows_inventory,
    compare_versions,
    evaluate_browser_cve,
    evaluate_chain_intersection,
    load_patch_baselines,
    parse_version_tuple,
    verify_v8_commit_provenance,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
BASELINES_PATH = REPO_ROOT / "config" / "patch_baselines.json"


class PatchAuditTests(unittest.TestCase):
    def setUp(self) -> None:
        self.baselines = load_patch_baselines(BASELINES_PATH)

    def test_version_parsing_and_comparison(self) -> None:
        self.assertEqual(parse_version_tuple("152.0.7977.82"), (152, 0, 7977, 82))
        self.assertIsNone(parse_version_tuple("152.0.beta.1"))
        self.assertIsNone(parse_version_tuple(""))
        self.assertEqual(compare_versions("152.0.7977.81", "152.0.7977.82"), -1)
        self.assertEqual(compare_versions("152.0.7977.82", "152.0.7977.82"), 0)
        self.assertEqual(compare_versions("153.0.8010.37", "153.0.8010.36"), 1)
        self.assertIsNone(compare_versions("unknown", "153.0.8010.36"))

    def test_browser_cve_evaluation_states_including_82_rollout(self) -> None:
        cve_85046 = self.baselines["vulnerabilities"]["CVE-2026-85046"]
        cve_87491 = self.baselines["vulnerabilities"]["CVE-2026-87491"]
        outdated = [BrowserRecord("Google Chrome", "152.0.7977.60", "/app", "test", "2026-12-23T00:00:00Z")]
        stage1_only_fixed = [BrowserRecord("Google Chrome", "152.0.7977.82", "/app", "test", "2026-12-23T00:00:00Z")]
        both_fixed = [BrowserRecord("Google Chrome", "153.0.8010.36", "/app", "test", "2026-12-23T00:00:00Z")]
        malformed = [BrowserRecord("Google Chrome", "custom-dev-build", "/app", "test", "2026-12-23T00:00:00Z")]

        self.assertEqual(
            evaluate_browser_cve("CVE-2026-85046", cve_85046, "Darwin", outdated)[0].status,
            "outdated_below_verified_baseline",
        )
        self.assertEqual(
            evaluate_browser_cve("CVE-2026-85046", cve_85046, "Windows", stage1_only_fixed)[0].status,
            "patched",
        )
        self.assertEqual(
            evaluate_browser_cve("CVE-2026-87491", cve_87491, "Windows", stage1_only_fixed)[0].status,
            "outdated_below_verified_baseline",
        )
        self.assertEqual(
            evaluate_browser_cve("CVE-2026-87491", cve_87491, "Darwin", both_fixed)[0].status,
            "patched",
        )
        self.assertEqual(
            evaluate_browser_cve("CVE-2026-85046", cve_85046, "Darwin", malformed)[0].status,
            "unknown_version_format",
        )
        self.assertEqual(
            evaluate_browser_cve("CVE-2026-85046", cve_85046, "Darwin", [])[0].status,
            "not_installed_or_not_detected",
        )

    def test_windows_inventory_and_three_cve_chain_intersection(self) -> None:
        unverified_inv = {
            "windows": {"build_number": "22000", "version": "10.0.22000", "recent_hotfixes": [{"hotfix_id": "KB5000001"}]},
            "browsers": [{"filename": "chrome.exe", "version": "152.0.7977.60"}],
        }
        assessments_unverified = audit_windows_inventory(unverified_inv, self.baselines, target_label="win_unverified")
        results = {r.cve_id: r for r in assessments_unverified}
        self.assertEqual(results["CVE-2026-85046"].status, "outdated_below_verified_baseline")
        self.assertEqual(results["CVE-2026-87491"].status, "outdated_below_verified_baseline")
        self.assertEqual(results["CVE-2026-85880"].status, "unknown_requires_kb_verification")
        ix_unverified = evaluate_chain_intersection(assessments_unverified, "win_unverified")
        self.assertEqual(ix_unverified.full_chain_status, "browser_stages_outdated_kernel_kb_unverified")

        partial_inv = {
            "windows": {"build_number": "22000", "version": "10.0.22000", "recent_hotfixes": []},
            "browsers": [{"filename": "chrome.exe", "version": "152.0.7977.83"}],
        }
        assessments_partial = audit_windows_inventory(partial_inv, self.baselines, target_label="win_partial")
        ix_partial = evaluate_chain_intersection(assessments_partial, "win_partial")
        self.assertEqual(ix_partial.full_chain_status, "partial_exposure_stage1_patched_stage2_outdated")

        patched_inv = {
            "windows": {"build_number": "22000", "version": "10.0.22000", "recent_hotfixes": [{"hotfix_id": "KB5122882"}]},
            "browsers": [{"filename": "chrome.exe", "version": "153.0.8010.37"}],
        }
        assessments_patched = audit_windows_inventory(patched_inv, self.baselines, target_label="win_patched")
        ix_patched = evaluate_chain_intersection(assessments_patched, "win_patched")
        self.assertEqual(ix_patched.full_chain_status, "chain_remediated_all_stages_patched")

    @patch("src.patch_audit.subprocess.run")
    def test_v8_commit_provenance_verification_both_cves(self, mock_run: MagicMock) -> None:
        for cve_id in ("CVE-2026-85046", "CVE-2026-87491"):
            patch_meta = self.baselines["vulnerabilities"][cve_id]["upstream_patch"]
            sha = patch_meta["commit_sha"]
            files = "\n".join(patch_meta["expected_files"])
            mock_run.side_effect = [
                MagicMock(returncode=0, stdout=sha + "\n", stderr=""),
                MagicMock(returncode=0, stdout=files + "\n", stderr=""),
                MagicMock(returncode=0, stdout=f"{sha}\nFix subject\n2026-08-07T00:00:00Z\n2026-08-07T00:00:00Z\n", stderr=""),
            ]
            with TemporaryDirectory() as tmp:
                res = verify_v8_commit_provenance(tmp, cve_id, self.baselines)
            self.assertTrue(res["expected_files_verified"])
            self.assertEqual(res["upstream_commit"], sha)
            self.assertFalse(res["live_exploitation_performed"])


if __name__ == "__main__":
    unittest.main()
