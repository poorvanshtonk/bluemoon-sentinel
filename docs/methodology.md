# Safe Research & Reproduction Methodology

This project investigates a publicly disclosed multi-stage exploit chain (**BlueMoon**) under strict defensive and ethical boundaries. No weaponized browser pages, sandbox-escape payloads, shellcode, or kernel privilege-escalation exploits are developed, stored, or executed.

---

## 1. Epistemic Framework (Categories A–D)

Every finding in BlueMoon Sentinel is tagged with one of four epistemic categories and an explicit confidence rating (`High confidence`, `Medium confidence`, `Low confidence`, or `Unverified`):

1. **A — Publicly Documented Facts:** Directly verifiable in official vendor advisories (Chromium Releases, MSRC `CVE-2026-85880`), upstream Git commits (`v8/v8`), or primary incident reports (Proofpoint and Volexity, September 9, 2026).
2. **B — Independently Reproduced Observations:** Outputs produced directly by running read-only audits, upstream commit checks, reference-repo baseline tests, and deterministic synthetic-fixture regression suites on our macOS research host.
3. **C — Technical Interpretations:** Engineering conclusions derived from combining source patches with documented browser/OS security architecture (e.g., why `--type=renderer` spawning an external binary signals sandbox failure).
4. **D — Unverified Hypotheses:** Aspects not observable without unreleased attacker samples or a live unpatched Windows kernel testbed.

---

## 2. Safe Reproduction Workflow (Task 2)

Rather than attempting live memory corruption, we reproduce bounded, verifiable technical evidence across three defensive dimensions:

### Step 1 — Reference Repository Audit & Defect Reproduction
- Inspected `AmpedWasTaken/BlueMoon-Windows-Exploit-Chain` (pinned locally at commit `919a14e45da7bac4fa7dc8bc9d0ffe8e5fcd9b55` under `reference/source/`, excluded from Git commits).
- Executed `python3 -m unittest discover -s tests -v` in the reference tree and reproduced a baseline `ImportError` (`tests/test_hunt_chain.py` imports `time_near`, whereas `tools/hunt_chain.py` defines `near`).
- Addressed this defect in BlueMoon Sentinel (`src/detection.py` exports and tests `time_near` directly) while expanding format coverage to Sysmon XML and configurable JSON rules.

### Step 2 — Upstream V8 Source & Patch Provenance Verification
- Verified the exact upstream V8 fixing commits for **both** browser stages against the official `v8/v8` repository:
  - Stage 1 (`CVE-2026-85046`): Commit `e0562d87ad9c17042b581582c99237d798572e67` (`2026-08-07`, 3 files changed including `regress-crbug-542403045.js`).
  - Stage 2 (`CVE-2026-87491`): Commit `36079c36283aaf3d0cee0797e46ddc278988f7f2` (`2026-08-11`, 7 files changed including `test/mjsunit/sandbox/regress/regress-543557673.js`).
- Implemented read-only local Git object verification (`verify_v8_commit_provenance` in `src/patch_audit.py`) so defenders with a local `v8` checkout can validate patch presence without running a vulnerable browser.

### Step 3 — Deterministic Synthetic Telemetry & Patch Baseline Verification
- Executed read-only macOS environment auditing (`Darwin 27.2.1`, local Chrome `144.0.7559.97`) and offline Windows inventory auditing (`fixtures/synthetic_windows_inventory.json`).
- Validated behavioral process-lineage correlation across synthetic JSON (`fixtures/synthetic_events.json`) and Sysmon XML (`fixtures/synthetic_events.xml`) fixtures, hashing all inputs into `evidence/evidence_manifest.json`.

---

## 3. What Collected Evidence Proves vs. Does Not Prove

| Evidence Artifact | What It Proves | What It Does NOT Prove |
| :--- | :--- | :--- |
| Upstream V8 commit diffs (`e0562d87`, `36079c36`) | Exact compiler root causes and file-level fixes for `CVE-2026-85046` and `CVE-2026-87491`. | Full-chain browser-to-SYSTEM weaponization reliability on a target binary. |
| `src/patch_audit.py` assessment | Whether observed Chrome releases or listed Windows KBs meet verified September 2026 vendor baselines. | That an outdated build is actively compromised, or that a Windows build without listed KBs lacks a newer superseding rollup. |
| `BM-DET-001..004` alerts on `fixtures/` | Parser correctness, `ProcessGuid` temporal joining, and detection rule firing on post-escape process patterns. | In-memory exploitation of any specific V8 or ALPC CVE (`cve_exploitation_proven` is always `False`). |
