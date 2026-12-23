# BlueMoon Sentinel — Final Technical Research & Defensive Engineering Report

## 1. Cover Page

| Document Metadata | Value |
| :--- | :--- |
| **Title** | **BlueMoon Sentinel: Browser-to-Windows Exploit-Chain Research & Defensive Detection Toolkit** |
| **Repository** | `https://github.com/poorvanshtonk/bluemoon-sentinel` |
| **Date** | 23 December 2026 |
| **Subject CVEs** | `CVE-2026-85046` (V8 Type Confusion), `CVE-2026-87491` (V8 Sandbox Escape), `CVE-2026-85880` (Windows ALPC Kernel LPE) |
| **Development Environment** | MacBook Pro (M4 Pro), macOS (`Darwin 27.2.1`, `arm64`), Python 3.11+ Standard Library |
| **Safety & Scope Posture** | Authorized Defensive Research — Offline Telemetry, Read-Only Auditing, Zero Offensive Payloads |

---

## 2. Executive Summary

Between August 28 and early September 2026, multiple state-aligned espionage clusters rapidly deployed a three-stage browser-to-Windows exploit chain tracked as **BlueMoon** (`Classification B`, Proofpoint & Volexity, `2026-09-09`). Initiated from a malicious web link, BlueMoon combined **`CVE-2026-85046`** (Chromium V8 JIT `Array.prototype.sort` type confusion) and **`CVE-2026-87491`** (Chromium V8 WebAssembly `WasmGetOwnProperty` side-effect mismatch escaping the V8 Heap Sandbox) with **`CVE-2026-85880`** (Microsoft Windows ALPC `RtlpCreateServerAcl` heap buffer overflow) to break out of the Chromium renderer sandbox and achieve `NT AUTHORITY\SYSTEM` code execution (`Classification A/B`, `High confidence`).

Both Chromium vulnerabilities exploited an open-source **patch gap**: their upstream V8 fixes (`e0562d87` on `2026-08-07` and `36079c36` on `2026-08-11`) were publicly visible in Git **27 to 28 days** before reaching Google Chrome Desktop Stable releases on `2026-09-03` and `2026-09-08` (`Classification A`). **BlueMoon Sentinel** delivers rigorous primary-source analysis across every stage and trust boundary alongside an offline Python 3.11+ defensive toolkit providing three-CVE version-intersection auditing, Sysmon Event ID 1 (`JSON`/`NDJSON`/`XML`) lineage detection, SHA-256 chain-of-custody integrity, and automated PII redaction.

---

## 3. Problem Statement

Modern endpoint compromises targeting hardened browsers rarely rely on a single bug; they traverse layered user-mode and kernel-mode isolation boundaries while exploiting the operational window between open-source commit publication and enterprise fleet patch convergence. Defenders evaluating multi-stage chains face three core engineering challenges:
1. **Evidentiary Rigor:** Separating directly verified upstream code fixes from inferred stage-coupling mechanics when raw attacker landing pages are unavailable.
2. **Sound Exposure Auditing:** Determining joint exposure across multi-vendor CVEs without overclaiming full-chain vulnerability from a single outdated binary or an unverified Windows major build number.
3. **High-Signal Detection Within Telemetry Limits:** Identifying post-escape browser process anomalies via Sysmon Event ID 1 while accounting for legitimate browser updaters, `ProcessGuid` correlation pitfalls, and in-memory blind spots.

---

## 4. Scope and Methodology

### Standardized Evidence Classification

| Classification | Meaning |
|---|---|
| A | Directly verified evidence |
| B | Independently corroborated evidence |
| C | Technical inference |
| D | Unverified hypothesis |

### Defensive Research Methodology
- **Primary-Source Verification (`A`):** Inspected upstream V8 commits, official Google Chrome Releases desktop advisories, MSRC `CVE-2026-85880`, CISA KEV listings, and the assignment reference repository (`AmpedWasTaken/BlueMoon-Windows-Exploit-Chain`, commit `919a14e45da7bac4fa7dc8bc9d0ffe8e5fcd9b55`).
- **Strict Non-Weaponization:** Zero browser exploits, V8 sandbox-escape scripts, shellcode, or kernel LPE payloads were built or executed.
- **Environment Honesty:** All code execution, unit tests (`23/23`), and CLI runs were verified on **macOS (MacBook Pro M4 Pro)**. Optional Windows PowerShell collectors (`scripts/windows/*.ps1`) and live Windows kernel/AppContainer behaviors are explicitly separated and labeled unvalidated on Windows.

---

## 5. Three CVE Analyses

| Attribute | Stage 1: `CVE-2026-85046` | Stage 2: `CVE-2026-87491` | Stage 3: `CVE-2026-85880` |
| :--- | :--- | :--- | :--- |
| **Class & CWE** | Type Confusion (`CWE-843`) | Out-of-Bounds Write (`CWE-787`) | Heap Buffer Overflow (`CWE-122`) |
| **Component** | V8 `Maglev` & `TurboFan` Compilers | V8 WebAssembly & `Turboshaft` | Windows Kernel ALPC (`ntoskrnl.exe`) |
| **Vendor / NVD Rating** | Chromium `High` / NVD `High (8.8)` | Chromium `Medium` / NVD `High (8.8)` | Microsoft `Important` / NVD `High (7.8)` |
| **Upstream Commit / Fix** | `e0562d87ad9c17042b581582c99237d798572e67` (`2026-08-07`) | `36079c36283aaf3d0cee0797e46ddc278988f7f2` (`2026-08-11`) | Microsoft Sept 2026 Cumulative Updates (`2026-09-08`) |
| **Fixed Stable Release** | Chrome `152.0.7977.82/.83` (Win/Mac), `.82` (Linux) (`2026-09-03`) | Chrome `153.0.8010.36/.37` (Win/Mac), `.36` (Linux) (`2026-09-08`) | `KB5122876`, `KB5122882`, `KB5123065`, etc. (`2026-09-08`) |
| **CISA KEV Added** | `2026-09-04` (`A`) | `2026-09-09` (`A`) | `2026-09-08` (`A`) |

1. **`CVE-2026-85046` Mechanics (`Classification A`):** `Maglev` and `TurboFan` unioned polymorphic receiver `elements_kind` feedback (`{PACKED_SMI_ELEMENTS, PACKED_ELEMENTS}` → `PACKED_ELEMENTS`) when inlining `Array.prototype.sort`. A user `comparefn` mutating the receiver back to `PACKED_SMI_ELEMENTS` (`a.fill(0)`) passed the post-callback map check because the narrowed map belonged to the original polymorphic set, causing snapshotted `HeapObject` pointers to be copied back into a Smi-typed array without write barriers.
2. **`CVE-2026-87491` Mechanics (`Classification A`):** `Turboshaft` modeled the WebAssembly builtin `WasmGetOwnProperty` as side-effect-free (`kNoThrow`, no heap-write), eliminating redundant metadata reloads across the call. However, its Torque implementation called `GetPropertyWithReceiver()`, invoking user-defined JavaScript getters that mutated WebAssembly state mid-call and triggered an out-of-bounds write across the V8 Heap Sandbox boundary. Chromium assigns `Medium` vendor severity because V8 sandbox escapes remain inside the outer OS renderer sandbox unless chained.
3. **`CVE-2026-85880` Mechanics (`Classification A/B`):** A `Local`-vector heap-based buffer overflow in Windows ALPC involving server ACL construction (`RtlpCreateServerAcl`). Invoked via reachable `ntdll` ALPC/WNF system calls from native renderer execution, kernel pool corruption elevates process token privileges to `NT AUTHORITY\SYSTEM`.

---

## 6. Attack-Chain Analysis

```mermaid
flowchart TD
    U["0. Untrusted Web Content & Web Worker Fingerprinting [B]"]
    S1["1. CVE-2026-85046: V8 Inline sort Type Confusion -> Intra-Cage Heap R/W [A]"]
    S2["2. CVE-2026-87491: WasmGetOwnProperty Mismatch -> V8 Sandbox Escape / Native Ring 3 [A]"]
    S3["3. CVE-2026-85880: Windows ALPC RtlpCreateServerAcl Overflow -> Ring 0 SYSTEM LPE [A/B]"]
    FO["4. Follow-On: Privileged Browser Context & Stage-Two Payload Execution [B/C]"]

    U -->|"Chromium + Targeted Windows Build"| S1
    S1 -->|"HYP-01 [D: UNVERIFIED heap coupling]"| S2
    S2 -->|"Invokes reachable ALPC/WNF syscalls"| S3
    S3 -->|"Defeats AppContainer & MIC"| FO
```

### Stage Transitions & Three-CVE Version Intersection
- **Necessity of Sequential Stages (`C`):** Stage 1 alone cannot escape the V8 Heap Sandbox's 32-bit compressed pointers; Stages 1+2 alone remain trapped inside the Windows Renderer `AppContainer` (`Untrusted` IL); Stage 3 (`Local` vector) cannot be reached from JavaScript without Stage 2's native Ring 3 execution.
- **Unverified Coupling (`HYP-01`, `D`):** Because the raw BlueMoon landing page is unavailable publicly, whether Stage 2 strictly required Stage 1's heap primitives or used Stage 1 for reliability remains **`UNVERIFIED`**.
- **Version Intersection Rule (`src/patch_audit.py`):** Full chain exposure requires concurrent exposure across **all three** stages on a Windows host (`OS == Windows` AND `Chrome < 152.0.7977.83` AND `Chrome < 153.0.8010.37` AND `Sept 2026 Windows KB missing`), using platform-aware comparison so a Windows/macOS host on `.82` or `.36` is never falsely marked `patched` based on the Linux floor. Outdated Chrome on macOS yields `partial_browser_exposure_non_windows_host`, and an unverified Windows KB list yields `browser_stages_outdated_kernel_kb_unverified` rather than overclaiming full-chain vulnerability.

---

## 7. Security-Boundary Analysis

| Security Boundary | Implementation Mechanism | Chain Impact & Limitations |
| :--- | :--- | :--- |
| **JavaScript / V8 Managed Heap** | Hidden-class *Maps*, `elements_kind` checks, GC write barriers. | Breached by `CVE-2026-85046` (`A`). |
| **V8 Heap Sandbox** | 4 GB pointer-compressed heap cage (`CageBase + Offset32`) + type-tagged out-of-sandbox `ExternalPointerTable` / `TrustedPointerTable`. | Contains Stage 1; breached by `CVE-2026-87491` (`A`). |
| **Chromium Site Isolation** | Dedicated OS renderer process per `eTLD+1` origin + CORB/ORB. | Protects cross-origin tabs during Stages 1–2; bypassed once Stage 3 grants `SYSTEM` (`C`). |
| **Windows Renderer Sandbox & Mojo Broker** | `Untrusted`/`Low` IL, `AppContainer` token, Job object (`JOB_OBJECT_LIMIT_ACTIVE_PROCESS`), `MITIGATION_WIN32K_DISABLE`, Mojo IPC validation. | Blocks filesystem/child-process access and `win32kfull.sys`, but leaves core `ntoskrnl.exe` ALPC syscalls reachable (`A/C`). |
| **Windows Executive (Ring 0)** | Security Reference Monitor, Mandatory Integrity Control, ALPC port ACLs. | Breached by `CVE-2026-85880` (`RtlpCreateServerAcl` heap overflow) (`A/B`). |

---

## 8. Patch Analysis

- **Stage 1 (`e0562d87ad9c17042b581582c99237d798572e67`, `A`):** Modifies `src/compiler/js-call-reducer.cc` (`+12/-0`) and `src/maglev/maglev-graph-builder.cc` (`+10/-0`) to require uniform `elements_kind` across all polymorphic receiver maps before inlining `Array.prototype.sort`, plus `test/mjsunit/regress/regress-crbug-542403045.js` (`+89/-0`). Exposed a **27-day patch gap** (`2026-08-07` to `2026-09-03`).
- **Stage 2 (`36079c36283aaf3d0cee0797e46ddc278988f7f2`, `A`):** Removes `GetPropertyWithReceiver()` from `src/builtins/wasm.tq` (`-29`) and adds a CodeStubAssembler data-property-only lookup in `src/builtins/builtins-wasm-gen.cc` (`+65`) alongside descriptor updates and `test/mjsunit/sandbox/regress/regress-543557673.js` (`+125/-0`), eliminating getter execution. Exposed a **28-day patch gap** (`2026-08-11` to `2026-09-08`).
- **Stage 3 (Microsoft Sept 2026 Cumulative Updates, `A`):** Closed-source kernel fix (`2026-09-08`). Because base Windows build numbers (`19045`, `22000`) do not increment across monthly updates, patch verification requires checking installed KBs or Update Build Revision (`UBR`) values post-reboot.

---

## 9. Defensive Toolkit Architecture

```mermaid
flowchart LR
    CFG["config/ (patch_baselines.json & detection_rules.json)"]
    FIX["fixtures/ (Synthetic Sysmon JSON, XML & Windows Inventory)"]
    PA["src/patch_audit.py (Host/Offline Audit & 3-CVE Intersection)"]
    TP["src/telemetry.py (Bounded JSON/NDJSON/XML Parser)"]
    DE["src/detection.py (Rules Engine & ProcessGuid Join)"]
    EM["src/evidence.py (SHA-256 & PII/Bearer Redaction)"]
    RG["src/report_generator.py (JSON & Markdown Reports)"]

    CFG --> PA
    CFG --> DE
    FIX --> PA
    FIX --> TP
    TP --> DE
    PA --> RG
    DE --> RG
    CFG --> EM
    FIX --> EM
    EM --> RG
```

Implemented in `src/main.py` (`audit`, `analyze`, `run`) using only the Python 3.11+ standard library:
- **Hardened Input Parsing:** 5 MiB cap on config/inventory JSONs, 20 MiB cap on telemetry logs, and full-buffer `<!DOCTYPE`/`<!ENTITY` XML rejection preventing >4 KiB comment-padded XXE/entity-expansion payloads.
- **Platform Isolation:** Optional Windows collectors (`scripts/windows/*.ps1`) are cleanly separated from cross-platform Python analysis modules.

---

## 10. Detection Engineering

Four configurable behavioral rules in `config/detection_rules.json` target post-escape `Execution` and `Privilege Escalation` process lineage:

| Rule ID | Objective & Core Logic | Severity / Confidence | Key False Positives & Blind Spots |
| :--- | :--- | :---: | :--- |
| `BM-DET-001` | Browser (`chrome.exe`/`msedge.exe`/`brave.exe`) spawning command shells; upgrades confidence to `high` on same-host, non-zero `ProcessGuid` descendant network retrieval within `120s`. | `high` / `medium -> high` | *FP:* Native Messaging hosts, WebDriver.<br>*Blind spot:* Fileless in-memory broker injection. |
| `BM-DET-002` | Browser directly invoking `curl.exe`, `bitsadmin.exe`, or `certutil.exe` with URL/`-urlcache` arguments. | `high` / `medium` | *FP:* Custom developer URI handlers.<br>*Blind spot:* Direct `WinHTTP` socket retrieval. |
| `BM-DET-003` | Parent carrying `--type=renderer` spawning any non-browser/non-crashpad executable (renderer sandbox violation). | `critical` / `high` | *FP:* Explicit `--no-sandbox` debug runs.<br>*Blind spot:* Logs missing `ParentCommandLine`. |
| `BM-DET-004` | Non-updater browser child running under `NT AUTHORITY\SYSTEM` or `High`/`System` integrity. | `critical` / `high` | *FP:* *Run as Administrator* browsers.<br>*Blind spot:* In-memory token swaps with zero child spawns. |

Every alert sets `cve_exploitation_proven: False` and includes analyst investigation steps. Sysmon Event ID 1 cannot observe Stages 1–2 in memory and must be paired with kernel ETW / EDR memory telemetry for fileless implants.

---

## 11. Validation and Testing

- **Reference Repo Baseline Audit (`A`):** Reproduced an out-of-the-box `ImportError` (`time_near` vs `near`) in `AmpedWasTaken/BlueMoon-Windows-Exploit-Chain` (`919a14e4...`) and resolved it in `src/detection.py`.
- **Automated Regression Suite (`B`):** **23 / 23 unit and integration tests pass** under both `python3 -m unittest discover -s tests -v` and `./.venv/bin/pytest -v`, plus GitHub Actions CI across Python `3.11` and `3.12`.
- **Verified Test Scenarios:** Platform-aware `.82/.83` and `.36/.37` Chrome split-rollout boundaries (Linux vs. Windows/macOS), three-CVE chain intersection states, JSON/NDJSON/XML parsing, >4 KiB padded `DOCTYPE` blocking, null-GUID (`{00000000-...}`) and cross-host correlation rejection, zero false positives on benign baselines (`notepad.exe`, `--type=renderer` self-spawn, `GoogleUpdate.exe` under `SYSTEM`), SHA-256 hashing, and path-safe PII/`Bearer` redaction.

---

## 12. Evidence Integrity

`src/evidence.py` enforces non-fabricated chain-of-custody records (`evidence/evidence_manifest.json`) verified against `shasum -a 256`:

| ID | Artifact | Tier | Size (B) | Verified SHA-256 Digest |
| :--- | :--- | :---: | ---: | :--- |
| `EVID-001` | `config/patch_baselines.json` | `A` | 4734 | `bf58486d36a853c307ba6aafbfeb8e9cfcfc444f9a816bea941c5c762a80cdb9` |
| `EVID-002` | `config/detection_rules.json` | `C` | 8277 | `5aec4034674262a4c76be10bd6cd27e7e48d04d97a212d30871f89431ca670e8` |
| `EVID-003` | `fixtures/synthetic_windows_inventory.json` | `B` | 699 | `6e8e3292d434032232f5a01d700a9727b63a29505199cb382c30d81fbb045a7b` |
| `EVID-004` | `fixtures/synthetic_events.json` | `B` | 3979 | `8362ce657efadf409d142947ed617e5b3e5085de87149d41acb14b86d91b4f72` |
| `EVID-005` | `fixtures/synthetic_events.xml` | `B` | 2347 | `62de81a9adde9d3b6adc367abfe2e4ea58bc12f81594c55481edc97a0dbbddb1` |

---

## 13. Mitigations

1. **Rapid Patch-Gap Governance:** Enforce enterprise auto-updates and 24–48h relaunch deadlines to **Chrome `>= 153.0.8010.37` on Windows/macOS (`>= 153.0.8010.36` on Linux)** and **Microsoft September 2026+ Cumulative Updates** (verifying post-patch reboot completion).
2. **JIT & WebAssembly Hardening:** Disable V8 JIT (`JavaScriptJitAllowed = false`) on untrusted external sites for high-risk personas, neutralizing `Maglev`, `TurboFan`, and `Turboshaft` optimization vulnerabilities.
3. **Sandbox & Application Control:** Prohibit `--no-sandbox` via policy and restrict unsigned binaries and unneeded CLI downloaders under WDAC/AppLocker.
4. **Incident Containment:** On confirmed `BM-DET-003`/`004` alerts, network-contain the host via EDR, preserve volatile browser memory, revoke DPAPI/SSO sessions, and re-image confirmed kernel-compromised endpoints.

---

## 14. Limitations

- **macOS Development Environment (`MacBook Pro M4 Pro`):** Live Windows kernel ALPC behavior, Windows `AppContainer` token inspection, and `scripts/windows/*.ps1` were **not** tested on a live Windows host and remain unvalidated on Windows.
- **Unverified Hypotheses (`Classification D — UNVERIFIED`):** Exact Stage 1-to-Stage 2 landing-page heap coupling (`HYP-01`), shared exploit-broker attribution (`HYP-02`), and closed-source `ntoskrnl.exe` `RtlpCreateServerAcl` binary diff details (`HYP-03`) remain `UNVERIFIED`.
- **Telemetry Scope:** Sysmon Event ID 1 detects child-process creation only and cannot detect purely in-memory post-LPE implants that spawn zero child processes.

---

## 15. References

1. **V8 Commit `e0562d87` (`CVE-2026-85046`, `2026-08-07`):** https://github.com/v8/v8/commit/e0562d87ad9c17042b581582c99237d798572e67
2. **V8 Commit `36079c36` (`CVE-2026-87491`, `2026-08-11`):** https://github.com/v8/v8/commit/36079c36283aaf3d0cee0797e46ddc278988f7f2
3. **Google Chrome Desktop Stable Advisory (`152.0.7977.82/.83`, `2026-09-03`):** https://chromereleases.googleblog.com/2026/09/stable-channel-update-for-desktop_01882797386.html
4. **Google Chrome 153 Desktop Stable Advisory (`153.0.8010.36/.37`, `2026-09-08`):** https://chromereleases.googleblog.com/2026/09/stable-channel-update-for-desktop_0808145027.html
5. **Microsoft MSRC (`CVE-2026-85880`, `2026-09-08`):** https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-85880
6. **CISA Known Exploited Vulnerabilities Catalog (`2026-09-04` to `09-09`):** https://www.cisa.gov/known-exploited-vulnerabilities-catalog
7. **Proofpoint (`2026-09-09`)** — *Once in a BlueMoon*: https://www.proofpoint.com/us/blog/threat-insight/once-bluemoon-multiple-state-aligned-threat-actors-rapidly-adopt-novel-exploit
8. **Volexity (`2026-09-09`)** — *Mind the (Patch) Gap*: https://www.volexity.com/blog/2026/09/09/mind-the-patch-gap-multiple-chinese-threat-actors-chain-0-day-exploits-in-chrome-windows/
9. **Reference Repository (`AmpedWasTaken/BlueMoon-Windows-Exploit-Chain`, `919a14e4...`):** https://github.com/AmpedWasTaken/BlueMoon-Windows-Exploit-Chain
10. **Chromium V8 Sandbox, Site Isolation & Windows Sandbox Docs:** https://v8.dev/blog/sandbox, https://www.chromium.org/Home/chromium-security/site-isolation/, https://chromium.googlesource.com/chromium/src/+/main/docs/design/sandbox.md

---

## 16. Final Conclusion

The **BlueMoon** campaign demonstrates that modern browser and OS sandboxes succeed at forcing attackers to expend three distinct vulnerabilities across separate trust boundaries—yet open-source commit-to-release patch gaps significantly lower the cost of assembling user-mode stages when paired with a stockpiled Windows kernel LPE. By combining verifiable upstream patch analysis, conservative three-CVE version-intersection auditing, and host/GUID-hardened Sysmon lineage detection with explicit epistemic boundaries (`A`–`D`), **BlueMoon Sentinel** provides an immediately reproducible, technically defensible foundation for enterprise posture assessment and post-escape threat hunting.
