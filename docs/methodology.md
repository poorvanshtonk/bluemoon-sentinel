# Safe Research & Reproduction Methodology

This project investigates the publicly disclosed **BlueMoon** exploit chain under strict defensive boundaries. Zero browser exploits, V8 sandbox-escape payloads, shellcode, or Windows ALPC privilege-escalation exploits are implemented or executed.

---

## 1. Standardized Evidence Classification Scale

Every claim in `research/`, `docs/`, and `reports/` uses this consistent four-level classification:

| Classification | Meaning |
|---|---|
| A | Directly verified evidence |
| B | Independently corroborated evidence |
| C | Technical inference |
| D | Unverified hypothesis |

---

## 2. Bounded Defensive Reproduction Workflow

1. **Reference Repository Audit (`Classification A`):**
   - Cloned `AmpedWasTaken/BlueMoon-Windows-Exploit-Chain` (`919a14e45da7bac4fa7dc8bc9d0ffe8e5fcd9b55`) locally under `reference/source/` (excluded from Git).
   - Executed `python3 -m unittest discover -s tests -v` on the reference repository and reproduced a baseline `ImportError` (`tests/test_hunt_chain.py` imports `time_near`, whereas `tools/hunt_chain.py` defines `near`).
2. **Upstream Patch & Advisory Verification (`Classification A`):**
   - Directly verified V8 commits `e0562d87ad9c17042b581582c99237d798572e67` (`CVE-2026-85046`) and `36079c36283aaf3d0cee0797e46ddc278988f7f2` (`CVE-2026-87491`), official Google Chrome Desktop Stable advisories (`2026-09-03` and `2026-09-08`), MSRC `CVE-2026-85880`, and CISA KEV catalog dates.
3. **Offline Synthetic Validation on macOS (`Classification B`):**
   - Executed read-only macOS host auditing (`MacBook Pro M4 Pro`, Chrome `144.0.7559.97`), offline Windows inventory intersection evaluation, and synthetic JSON/XML Sysmon telemetry detection across 23 automated `unittest` and `pytest` tests.

---

## 3. Evidentiary Boundaries (What Is Proven vs. Not Proven)

| Artifact / Observation | What It Proves | What It Does NOT Prove |
| :--- | :--- | :--- |
| Upstream V8 commits (`e0562d87`, `36079c36`) | Exact compiler root causes, changed source paths, and 27–28 day public patch-gap windows (`A`). | End-to-end weaponized exploit reliability or Stage 1-to-Stage 2 coupling (`HYP-01`, `D`). |
| `src/patch_audit.py` & 3-CVE Intersection | Whether observed Chrome versions and listed Windows KBs meet verified September 2026 baselines (`B`). | That an unverified Windows build lacking listed KBs in a truncated hotfix list is definitely vulnerable without UBR/MSRC checks. |
| `BM-DET-001..004` alerts on `fixtures/` | Parser safety, host/GUID-scoped temporal correlation, and post-escape lineage rule logic (`B`/`C`). | Actual in-memory CVE exploitation (`cve_exploitation_proven` is strictly `False`). |
