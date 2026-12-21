# Quality Assurance (QA) & Compliance Audit Report

- **Audit Date (UTC):** `2026-12-21` (Local: `2026-12-22`, ahead of `2026-12-24` submission deadline)
- **Host Platform Tested:** macOS (`Darwin 27.2.1`, `arm64`, Python `3.15.2`, `pytest 9.2.0`)
- **Live Windows Execution Claimed:** `No` (strictly separated)

---

## 1. Reference Repository Baseline Audit

During Phase 1 inspection of `AmpedWasTaken/BlueMoon-Windows-Exploit-Chain` (commit `919a14e45da7bac4fa7dc8bc9d0ffe8e5fcd9b55`, kept locally at `reference/source/` and excluded via `.gitignore`):
- Running `python3 -m unittest discover -s tests -v` in the reference repository produced **1 failure (`ImportError`)**: `tests/test_hunt_chain.py` imports `time_near`, while `tools/hunt_chain.py` defines `near`.
- **Resolution in BlueMoon Sentinel:** Implemented and unit-tested `time_near()` consistently in `src/detection.py`, added Sysmon XML support, configurable JSON rules, SHA-256 evidence management, PII redaction, and dual-format reporting.

---

## 2. Internal Defects Caught & Fixed During QA

1. **Redaction Regex Boundary Issue (`src/evidence.py`):**
   - *Symptom:* Initial `DOMAIN_USER_RE` pattern (`\b([A-Za-z0-9_.-]+)\\([A-Za-z0-9_.-]+)\b`) matched inside multi-segment Windows file paths (`\AppData\Local` and `Program Files\Google`) and failed to match the space in `NT AUTHORITY\SYSTEM`.
   - *Fix:* Tightened lookaround boundaries (`(?<![:\\/A-Za-z0-9_.-])(NT\s+AUTHORITY|[A-Za-z0-9_.-]+)\\([A-Za-z0-9_.-]+)(?![:\\/A-Za-z0-9_.-])`) and added regression assertions in `tests/test_reports.py` confirming `C:\Program Files\Google\Chrome\Application\chrome.exe`, `C:\Windows\System32\cmd.exe`, and `NT AUTHORITY\SYSTEM` remain intact while `CORP\AliceSmith`, `/Users/jdoe`, `C:\Users\Alice`, emails, and tokens are scrubbed.
2. **Pytest Collection Isolation (`pyproject.toml`):**
   - *Symptom:* Running bare `pytest` from repository root attempted to collect tests inside the local `reference/source/tests/` directory.
   - *Fix:* Added `pyproject.toml` setting `testpaths = ["tests"]` and `norecursedirs = ["reference", ".venv", ".git", "__pycache__"]`.

---

## 3. Automated Test Execution Summary

Both required test runners execute 22 test cases covering positive, negative, boundary, and error-handling paths with **0 failures**:

| Test Suite | Tests | Coverage Focus | `unittest` Status | `pytest` (`.venv`) Status |
| :--- | :---: | :--- | :---: | :---: |
| `tests/test_detection.py` | 7 | Benign exclusions, `BM-DET-001..004`, `ProcessGuid` join, `time_near` bounds, schema validation | `PASS` | `PASS` |
| `tests/test_patch_audit.py` | 4 | Dotted version comparator, browser CVE states, conservative Windows KB policy, V8 Git provenance (`e0562d87` & `36079c36`) | `PASS` | `PASS` |
| `tests/test_reports.py` | 3 | SHA-256 hashing, missing-file rejection, path-safe PII redaction, full CLI `run` pipeline | `PASS` | `PASS` |
| `tests/test_telemetry.py` | 8 | JSON/NDJSON/XML loaders, path normalization, UTC timestamps, 20 MiB cap, XXE/DOCTYPE blocking | `PASS` | `PASS` |
| **Total** | **22** | **Modules A–F End-to-End** | **22 / 22 OK** | **22 / 22 PASSED** |

---

## 4. Assignment Compliance Checklist

- [x] **Task 1 (Vulnerability Research):** `CVE-2026-85046`, `CVE-2026-87491`, and `CVE-2026-85880` documented with root causes, prerequisites, boundaries, patches, confidence labels, A/B/C/D epistemic categories, and primary citations (`research/*.md`).
- [x] **Task 2 (Safe Reproduction & Debugging):** Read-only V8 patch provenance checks, local macOS audit, reference-repo baseline defect reproduction, synthetic JSON/XML runs, and SHA-256 evidence manifest (`docs/methodology.md`, `evidence/`).
- [x] **Task 3 (Exploit-Chain & Security Boundaries):** Annotated Mermaid chain and trust-boundary diagrams analyzing Site Isolation, V8 Sandbox, Renderer AppContainer/Mojo Broker, and Windows ALPC (`research/attack-chain-analysis.md`, `research/security-boundaries.md`).
- [x] **Task 4 (Detection & Mitigation):** Configurable JSON detection rules with false-positive analysis, containment priorities, and non-exploiting patch verification guide (`config/detection_rules.json`, `docs/mitigation.md`).
- [x] **Modules A–F Working Code:** Implemented in Python 3.11+ standard library (`src/*.py`) with 22 passing automated tests (`tests/*.py`).
- [x] **Comprehensive 17-Section Report:** Delivered in `reports/sample-report.md` alongside automated CLI outputs (`reports/automated-assessment.md` & `.json`).
- [x] **Safety & Git Hygiene:** Zero exploit code; `reference/` and `docs/BlueMoon_Assignment.pdf` retained locally for reference and excluded from Git commits via `.gitignore`.
