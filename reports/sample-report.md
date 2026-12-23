# BlueMoon Chrome-to-Windows Exploit-Chain Research Report

- **Project:** BlueMoon Sentinel — Browser-to-Windows Security Research & Detection Toolkit
- **Assessment Date:** 22 December 2026
- **Research Host:** macOS (`Darwin 27.2.1`, `arm64`, Python `3.15.2`) — Offline & Read-Only Analysis
- **Safety Posture:** Strictly defensive; zero weaponized exploit code, payloads, or live kernel tampering.

---

## 1. Executive Summary

Between late August and early September 2026, multiple state-aligned espionage clusters rapidly adopted a multi-stage browser-to-Windows exploit kit tracked as **BlueMoon** (`High confidence`, Proofpoint & Volexity, 2026-09-09). From a malicious web link, BlueMoon chained two Chromium V8 vulnerabilities—**`CVE-2026-85046`** (JIT `Array.prototype.sort` type confusion) and **`CVE-2026-87491`** (`WasmGetOwnProperty` side-effect mismatch escaping the V8 Heap Sandbox)—with a Windows kernel local privilege-escalation flaw, **`CVE-2026-85880`** (ALPC `RtlpCreateServerAcl` heap buffer overflow), to break out of the browser renderer sandbox and execute commands with `SYSTEM` privileges (`High confidence`).

Crucially, both browser flaws exploited an open-source **"patch gap"**: their fixes and regression tests were committed publicly to upstream V8 on August 7 and August 11, 2026, roughly three to four weeks before shipping in Google Chrome Stable releases on September 3 and September 8, 2026 (`High confidence`). **BlueMoon Sentinel** provides a complete source-backed architectural analysis of all three stages alongside a working Python 3.11+ defensive toolkit for patch baseline auditing, offline Sysmon JSON/XML process-lineage detection, SHA-256 evidence management, and redacted reporting.

---

## 2. Scope and Methodology

- **Authorized Defensive Scope:** Evaluates vendor advisories, upstream V8 Git commits, architectural security boundaries, and synthetic endpoint telemetry (`High confidence`).
- **Epistemic Discipline:** Every claim distinguishes **(A)** publicly documented facts, **(B)** independently reproduced offline observations, **(C)** technical interpretations, and **(D)** unverified hypotheses.
- **Platform Separation:** All software tests and CLI audits were executed on macOS. Windows-only PowerShell collectors (`scripts/windows/*.ps1`) are separated and explicitly labeled unverified on live Windows hosts.

---

## 3. Threat Overview

Public reporting by Proofpoint (*Once in a BlueMoon*) and Volexity (*Mind the (Patch) Gap*) documented at least three distinct espionage clusters (including `TA412` / Violet Typhoon, `UTA0560`, and `UTA0565`) deploying identical BlueMoon exploit chains within a single week beginning August 28, 2026 against NGOs, defense, aerospace, and government targets (`High confidence`, Category A). Before delivering exploit stages, the framework used a Web Worker to fingerprint the victim's browser version and Windows OS build (`17763`, `19041–19045`, `20348`, `22000`), suggests a shared exploit-broker or quartermaster supply model (`Medium confidence`, Category C/D).

---

## 4. Individual CVE Analysis

| Stage | CVE ID | Component & Category | Fixed Release / Advisory Date | Confidence & Epistemic Label |
| :--- | :--- | :--- | :--- | :--- |
| **Stage 1** | `CVE-2026-85046` | Chromium V8 (`Maglev` / `TurboFan`) — Type Confusion (`CWE-843`), High (`8.8`) | Chrome `152.0.7977.82` (Linux) / `.83` (Win/Mac), `2026-09-03` | `High confidence` (**Category A & B**) |
| **Stage 2** | `CVE-2026-87491` | Chromium V8 WebAssembly (`Turboshaft`) — Memory Buffer Errors (`CWE-787`), High (`8.8`) | Chrome `153.0.8010.36` (Linux) / `.37` (Win/Mac), `2026-09-08` | `High confidence` (**Category A & B**) |
| **Stage 3** | `CVE-2026-85880` | Windows Kernel ALPC (`RtlpCreateServerAcl`) — Memory Buffer Errors (`CWE-122`), High (`7.8`) | Microsoft Sept 2026 Cumulative Updates, `2026-09-08` | `High confidence` on advisory (**Category A**); `Medium confidence` on binary internals (**Category C**) |

Detailed per-CVE analyses reside in `research/CVE-2026-85046.md`, `research/CVE-2026-87491.md`, and `research/CVE-2026-85880.md`.

---

## 5. Technical Root-Cause Analysis

1. **`CVE-2026-85046` (`High confidence`, Category A):** V8 commit `e0562d87ad9c17042b581582c99237d798572e67` proves that `Maglev` and `TurboFan` unioned polymorphic receiver `elements_kind` sets (e.g., `{PACKED_SMI_ELEMENTS, PACKED_ELEMENTS}` -> `PACKED_ELEMENTS`) when inlining `Array.prototype.sort`. A user `comparefn` callback could mutate the live array back to `PACKED_SMI_ELEMENTS` (via `arr.fill(0)`), pass the post-callback map check because the narrowed map belonged to the original feedback set, and receive `HeapObject` pointers copied back into a Smi-only backing store.
2. **`CVE-2026-87491` (`High confidence`, Category A):** V8 commit `36079c36283aaf3d0cee0797e46ddc278988f7f2` proves that `WasmGetOwnProperty` was declared side-effect-free (`kNoThrow`, no heap-write) in Turboshaft's builtin descriptor while its Torque body invoked `GetPropertyWithReceiver()`, triggering arbitrary JS getters. State mutations inside a getter invalidated compiler load-elimination assumptions, yielding an out-of-bounds write across the V8 Heap Sandbox boundary.
3. **`CVE-2026-85880` (`Medium-High confidence`, Category A/C):** MSRC and Volexity identify a heap-based buffer overflow in Windows ALPC server ACL creation (`RtlpCreateServerAcl`). Reachable via local ALPC/WNF system calls from a compromised renderer, kernel pool corruption permits token privilege modification to `NT AUTHORITY\SYSTEM`.

---

## 6. Browser Architecture

Chromium enforces a multi-process architecture separating the unprivileged **Renderer Process** (`--type=renderer`, handling untrusted HTML, CSS, JS, and WebAssembly) from the privileged **Browser Broker Process** (managing UI, disk, profile databases, and OS handles) and specialized utility processes (`--type=gpu-process`, `--type=network`) (`High confidence`, Category A). **Site Isolation** pins distinct registered domains (`eTLD+1`) into separate renderer processes so intra-renderer memory disclosure cannot leak cross-site credentials prior to OS sandbox escape (`High confidence`).

---

## 7. V8 Sandbox and Renderer Boundaries

To contain high-frequency V8 JIT bugs, Chromium places the V8 heap inside a dedicated virtual address reservation (**V8 Heap Sandbox**):
- Intra-heap references use 32-bit **Pointer Compression** (`CageBase + Offset32`), mathematically preventing compressed offsets from addressing native C++ memory outside the cage (`High confidence`).
- References to external C++ objects and executable code reside outside the sandbox in type-tagged indirection tables (**External Pointer Table**, **Trusted Pointer Table**, **Code Pointer Table**).
- Consequently, Stage 1 (`CVE-2026-85046`) grants intra-sandbox read/write but cannot hijack native renderer control flow without Stage 2 (`CVE-2026-87491`) violating trusted compiler/Wasm invariants across the V8 Sandbox boundary (`High confidence`, Category A/C).

---

## 8. Windows Broker and Kernel Security Boundaries

Even after Stage 2 achieves native Ring 3 execution inside `chrome.exe --type=renderer`, Windows enforces:
- **AppContainer & Untrusted/Low Integrity Tokens:** Blocks writes to Medium/High-IL objects, user files, and registry hives via Mandatory Integrity Control (`High confidence`).
- **Job Object & Win32k Lockdown:** Blocks direct child process spawning and disables legacy `win32kfull.sys` GDI/USER syscalls.
- **Mojo IPC & Core `ntoskrnl` Syscall Surface:** Renderers communicate with the Browser Broker over **Mojo IPC**, which relies on underlying Windows **ALPC** ports. Because core NT Executive ALPC/WNF syscalls remain callable from sandboxed user mode, `CVE-2026-85880` allowed the compromised renderer to attack Ring 0 directly without finding a Mojo broker logic flaw (`High confidence`, Category C).

---

## 9. Annotated Exploit-Chain Diagram

```mermaid
flowchart TD
    IN["Untrusted Web Content (Malicious Link / Watering Hole)"]
    FP["Web Worker Target Fingerprinting (Documented: Proofpoint/Volexity)"]
    B1["Stage 1: CVE-2026-85046 V8 Array.prototype.sort Type Confusion (Verified Commit e0562d87)"]
    B2["Stage 2: CVE-2026-87491 V8 WasmGetOwnProperty Sandbox Escape (Verified Commit 36079c36)"]
    B3["Stage 3: CVE-2026-85880 Windows ALPC RtlpCreateServerAcl LPE (Documented MSRC Advisory)"]
    EX["Privileged Execution Context / Operator Follow-On Activity (Campaign-Dependent)"]
    DV["Defensive Validation: Patch Baseline Audit + Sysmon Lineage Detection (Reproduced Locally)"]

    IN --> FP
    FP -->|"Unpatched Chrome + Targeted Windows Build"| B1
    B1 -->|"Intra-Sandbox Heap R/W (Inferred Coupling to Stage 2)"| B2
    B2 -->|"Crosses V8 Sandbox -> Native Renderer Ring 3"| B3
    B3 -->|"Crosses AppContainer & Ring 0 Kernel Boundary -> SYSTEM"| EX
    B1 -.->|"Audited via patch_audit.py"| DV
    B2 -.->|"Audited via patch_audit.py"| DV
    EX -.->|"Correlated via telemetry.py & detection.py"| DV
```

---

## 10. Safe Reproduction Methodology

In compliance with safety boundaries, reproduction used strictly non-weaponized artifacts (`High confidence`, Category B):
1. **Reference Repository Audit:** Cloned `AmpedWasTaken/BlueMoon-Windows-Exploit-Chain` (`919a14e45da7bac4fa7dc8bc9d0ffe8e5fcd9b55`) locally to `reference/source/` and reproduced an `ImportError` in its `tests/test_hunt_chain.py` (`time_near` vs. `near`).
2. **Upstream V8 Commit Provenance:** Queried official V8 commit objects `e0562d87ad9c17042b581582c99237d798572e67` and `36079c36283aaf3d0cee0797e46ddc278988f7f2` to confirm exact modified compiler files and upstream regression paths.
3. **Local Read-Only Audit & Synthetic Fixture Replay:** Executed `python3 -m src.main run` on macOS against local Chrome metadata (`144.0.7559.97`), an offline Windows 11 Build `22000` inventory fixture, and synthetic JSON/XML Sysmon logs.

---

## 11. Evidence Collected

All evaluated configs and fixtures were hashed with SHA-256 and recorded in `evidence/evidence_manifest.json` (`High confidence`, Category B):

| Evidence ID | Path | Epistemic Category | SHA-256 |
| :--- | :--- | :--- | :--- |
| `EVID-001` | `config/patch_baselines.json` | `A` (Directly verified evidence) | `bf58486d36a853c307ba6aafbfeb8e9cfcfc444f9a816bea941c5c762a80cdb9` |
| `EVID-002` | `config/detection_rules.json` | `C` (Technical inference) | `5aec4034674262a4c76be10bd6cd27e7e48d04d97a212d30871f89431ca670e8` |
| `EVID-003` | `fixtures/synthetic_windows_inventory.json` | `B` (Independently corroborated evidence) | `6e8e3292d434032232f5a01d700a9727b63a29505199cb382c30d81fbb045a7b` |
| `EVID-004` | `fixtures/synthetic_events.json` | `B` (Independently corroborated evidence) | `8362ce657efadf409d142947ed617e5b3e5085de87149d41acb14b86d91b4f72` |
| `EVID-005` | `fixtures/synthetic_events.xml` | `B` (Independently corroborated evidence) | `62de81a9adde9d3b6adc367abfe2e4ea58bc12f81594c55481edc97a0dbbddb1` |

*Interpretation Boundary:* These artifacts prove upstream patch structure, local Chrome baseline gap (`144.0.7559.97 < 153.0.8010.37` macOS target), and deterministic detection logic; they do **not** prove live CVE exploitation.

---

## 12. Detection Engineering

`config/detection_rules.json` and `src/detection.py` implement four transparent behavioral heuristics across high-level `Execution` and `Privilege Escalation` tactics:
- **`BM-DET-001` (`high` / `Execution`):** Browser spawning command interpreters (`cmd.exe`, `powershell.exe`, `pwsh.exe`), upgrading confidence to `high` when a `ProcessGuid`-linked child performs network retrieval within 120 seconds. *False positives:* Chrome Native Messaging hosts, WebDriver automation.
- **`BM-DET-002` (`high` / `Execution`):** Browser directly invoking transfer utilities (`curl.exe`, `bitsadmin.exe`, `certutil.exe`) with URL arguments. *False positives:* custom developer URI handlers.
- **`BM-DET-003` (`critical` / `Privilege Escalation`):** Parent carrying `--type=renderer` spawning any non-browser child executable. *False positives:* developers running `--no-sandbox`.
- **`BM-DET-004` (`critical` / `Privilege Escalation`):** Non-updater browser child running under `NT AUTHORITY\SYSTEM` or `High`/`System` integrity (excluding signed vendor updaters such as `GoogleUpdate.exe`).

Every emitted `DetectionFinding` explicitly sets `cve_exploitation_proven: False`.

---

## 13. Mitigation Recommendations

1. **Close the Browser Patch Gap:** Enforce enterprise auto-update and mandatory relaunch policies to keep Chromium browsers at **`>= 153.0.8010.37` on Windows/macOS (`>= 153.0.8010.36` on Linux)** within 24–48 hours of security releases (`High confidence`).
2. **Harden High-Risk Profiles via JIT/Wasm Policy:** Disable V8 JIT (`JavaScriptJitAllowed = false`) for untrusted web origins on high-risk endpoints, neutralizing compiler optimization bugs in `Maglev`, `TurboFan`, and `Turboshaft` (`High confidence`).
3. **Kernel Patching & Application Control:** Apply September 2026+ Windows cumulative updates (with reboot verification) and restrict arbitrary script/transfer utility spawning via WDAC/AppLocker.
4. **Incident Containment:** On `BM-DET-003` or `BM-DET-004` alerts, isolate host network connectivity immediately, preserve volatile memory/process state, revoke browser SSO tokens, and re-image confirmed kernel-compromised systems.

---

## 14. Patch Verification

Remediation is verified safely without running exploits via `src/patch_audit.py`:
- **Chromium:** Parses dotted release tuples with platform-aware split-rollout baselines (`>= 152.0.7977.82` on Linux vs. `>= 152.0.7977.83` on Windows/macOS for `CVE-2026-85046`; `>= 153.0.8010.36` on Linux vs. `>= 153.0.8010.37` on Windows/macOS for `CVE-2026-87491`). Malformed versions return `unknown_version_format`.
- **Windows (`CVE-2026-85880`):** Checks installed hotfixes against verified September 2026 KBs (`KB5122876`, `KB5122882`, etc.). If no matching KB appears on build `22000`, the auditor returns `unknown_requires_kb_verification` rather than inferring vulnerability from the major OS build number alone.
- **V8 Source Checkouts:** `verify_v8_commit_provenance()` validates commit SHAs and changed file sets in local `v8` Git repositories via read-only `git rev-parse` and `git diff-tree`.

---

## 15. Regression Testing

23 automated unit and integration tests across `tests/test_telemetry.py`, `tests/test_detection.py`, `tests/test_patch_audit.py`, and `tests/test_reports.py` validate:
- JSON array, NDJSON, and Sysmon XML parsing (including 20 MiB size limits and full-buffer `DOCTYPE`/`ENTITY` XXE blocking).
- Positive detections for `BM-DET-001..004`, null-GUID/cross-host correlation guards, and zero false alerts on benign fixtures (`notepad.exe`, `chrome.exe --type=renderer`, `GoogleUpdate.exe` as `SYSTEM`).
- Dotted version comparison, three-CVE version intersection, conservative Windows KB logic, SHA-256 hashing, and path-safe PII/Bearer redaction.
- Verified with **23/23 passing** under both `python3 -m unittest discover -s tests -v` and `.venv/bin/pytest -v`.

---

## 16. Limitations

- **macOS Execution Host (`High confidence`):** Live Windows kernel ALPC behavior, AppContainer token inspection, and `scripts/windows/*.ps1` were **not** executed on a Windows host and are not claimed as live-verified.
- **Closed-Source Windows Patch & Missing Raw Kit (`Unverified`):** Microsoft does not publish `ntoskrnl.exe` source diffs, and public threat reports omitted raw BlueMoon landing-page JS/Wasm payloads; exact Stage 1-to-Stage 2 heap coupling remains an unverified hypothesis (`HYP-01`).
- **Process-Telemetry Boundary:** Sysmon Event ID 1 cannot observe purely in-memory post-LPE browser injection that spawns zero child processes.

---

## 17. References

1. Proofpoint Threat Research (`2026-09-09`), *Once in a BlueMoon*: https://www.proofpoint.com/us/blog/threat-insight/once-bluemoon-multiple-state-aligned-threat-actors-rapidly-adopt-novel-exploit
2. Volexity (`2026-09-09`), *Mind the (Patch) Gap*: https://www.volexity.com/blog/2026/09/09/mind-the-patch-gap-multiple-chinese-threat-actors-chain-0-day-exploits-in-chrome-windows/
3. V8 Commit `e0562d87ad9c17042b581582c99237d798572e67` (`CVE-2026-85046`, `2026-08-07`): https://github.com/v8/v8/commit/e0562d87ad9c17042b581582c99237d798572e67
4. V8 Commit `36079c36283aaf3d0cee0797e46ddc278988f7f2` (`CVE-2026-87491`, `2026-08-11`): https://github.com/v8/v8/commit/36079c36283aaf3d0cee0797e46ddc278988f7f2
5. Microsoft Security Response Center (`2026-09-08`), *CVE-2026-85880*: https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-85880
6. Reference Repository (`AmpedWasTaken/BlueMoon-Windows-Exploit-Chain`, Commit `919a14e45da7bac4fa7dc8bc9d0ffe8e5fcd9b55`): https://github.com/AmpedWasTaken/BlueMoon-Windows-Exploit-Chain
7. Chromium V8 Sandbox & Windows Sandbox Design Docs: https://v8.dev/blog/sandbox and https://chromium.googlesource.com/chromium/src/+/main/docs/design/sandbox.md
