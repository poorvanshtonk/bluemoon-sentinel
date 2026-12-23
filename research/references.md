# Primary References & Evidence Classification Register

All technical claims in **BlueMoon Sentinel** are anchored to the primary vendor advisories, upstream source commits, and threat-intelligence reports cataloged below. No sources, versions, commit SHAs, or test outcomes have been fabricated.

---

## 1. Standardized Evidence Classification Scale

| Classification | Meaning |
|---|---|
| A | Directly verified evidence |
| B | Independently corroborated evidence |
| C | Technical inference |
| D | Unverified hypothesis |

---

## 2. Authoritative Source Register

| ID | Date | Publisher / Author | Direct Reference Link | Specific Claims Supported | Tier |
| :--- | :--- | :--- | :--- | :--- | :---: |
| `SRC-01` | `2026-08-07` | Chromium / V8 Project (Jakob Linke) | https://github.com/v8/v8/commit/e0562d87ad9c17042b581582c99237d798572e67 | Exact root cause, commit message, author timestamp, and 3 changed files (`js-call-reducer.cc`, `maglev-graph-builder.cc`, `regress-crbug-542403045.js`) for `CVE-2026-85046` (Issue `542403045`). | **A** |
| `SRC-02` | `2026-08-11` | Chromium / V8 Project (Jakob Kummerow) | https://github.com/v8/v8/commit/36079c36283aaf3d0cee0797e46ddc278988f7f2 | Exact root cause (`WasmGetOwnProperty` invoking JS getters despite no-side-effect descriptor), timestamp, and 7 changed files (including `test/mjsunit/sandbox/regress/regress-543557673.js`) for `CVE-2026-87491` (Issue `543557673`). | **A** |
| `SRC-03` | `2026-09-03` | Google Chrome Releases (Srinivas Sista) | https://chromereleases.googleblog.com/2026/09/stable-channel-update-for-desktop_01882797386.html | Official desktop fixed versions (`152.0.7977.82/.83` Win/Mac, `152.0.7977.82` Linux), Chromium `High` severity, reporter credit (`Salvatore Gulizia / Serotav`, `2026-08-04`), and in-the-wild exploitation confirmation for `CVE-2026-85046`. | **A** |
| `SRC-04` | `2026-09-08` | Google Chrome Releases | https://chromereleases.googleblog.com/2026/09/stable-channel-update-for-desktop_0808145027.html | Official Chrome 153 promotion (`153.0.8010.36` Linux, `153.0.8010.36/.37` Win/Mac), Chromium `Medium` severity, reporter credit (`Jihyeon Jeong`, SNU Compsec Lab, `2026-08-06`), and in-the-wild exploitation confirmation for `CVE-2026-87491`. | **A** |
| `SRC-05` | `2026-09-08` | Microsoft Security Response Center (MSRC) | https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-85880 | Official Windows ALPC heap-based buffer overflow (`CWE-122`) advisory, `Local` attack vector, `7.8` High severity score, and September 2026 Patch Tuesday cumulative update remediation for `CVE-2026-85880`. | **A** |
| `SRC-06` | `2026-09-04` to `09-09` | Cybersecurity and Infrastructure Security Agency (CISA) | https://www.cisa.gov/known-exploited-vulnerabilities-catalog | Federal confirmation of active exploitation in the wild: `CVE-2026-85046` (added `2026-09-04`), `CVE-2026-85880` (`2026-09-08`), and `CVE-2026-87491` (`2026-09-09`). | **A** |
| `SRC-07` | `2026-09-09` | Proofpoint Threat Research | https://www.proofpoint.com/us/blog/threat-insight/once-bluemoon-multiple-state-aligned-threat-actors-rapidly-adopt-novel-exploit | Primary campaign reporting on **BlueMoon**, rapid multi-actor adoption (`TA412` / Violet Typhoon and peer clusters) starting `2026-08-28`, Web Worker fingerprinting, three-stage chain composition, and stage-two payload delivery. | **B** |
| `SRC-08` | `2026-09-09` | Volexity Threat Research | https://www.volexity.com/blog/2026/09/09/mind-the-patch-gap-multiple-chinese-threat-actors-chain-0-day-exploits-in-chrome-windows/ | Independent corroboration of open-source Chromium patch-gap exploitation (`UTA0560`, `UTA0565`, `JungleBamboo`), WebAssembly sandbox escape role, and Windows kernel `RtlpCreateServerAcl` ALPC privilege escalation. | **B** |
| `SRC-09` | `2026-10-13` | Reference Repository (`AmpedWasTaken`) | https://github.com/AmpedWasTaken/BlueMoon-Windows-Exploit-Chain | Assignment defensive reference project (audited locally at commit `919a14e45da7bac4fa7dc8bc9d0ffe8e5fcd9b55` in `reference/source/`, excluded from Git); corroborated Windows target build table and baseline test defect (`time_near` vs `near`). | **A / B** |
| `DOC-01` | Current | Chromium / V8 Project | https://v8.dev/blog/sandbox | Design of the V8 Heap Sandbox, 32-bit pointer compression, and type-tagged out-of-sandbox pointer tables (`ExternalPointerTable`, `TrustedPointerTable`). | **A** |
| `DOC-02` | Current | Chromium Project | https://www.chromium.org/Home/chromium-security/site-isolation/ | Process-per-site (`eTLD+1`) isolation guarantees and why OS-level kernel privilege escalation bypasses cross-origin renderer separation. | **A** |
| `DOC-03` | Current | Chromium Project | https://chromium.googlesource.com/chromium/src/+/main/docs/design/sandbox.md | Windows Renderer Sandbox architecture: `Untrusted`/`Low` Integrity Levels, `AppContainer` tokens, Job objects, Win32k lockdown, and **Mojo IPC** broker validation. | **A** |
| `DOC-04` | Current | Microsoft Learn | https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon | Sysmon Event ID 1 (`ProcessCreate`) XML/field schema (`ProcessGuid`, `ParentProcessGuid`, `IntegrityLevel`, `ParentCommandLine`). | **A** |
| `DOC-05` | Current | Microsoft Learn | https://learn.microsoft.com/en-us/windows/win32/secauthz/appcontainer-isolation | Windows `AppContainer` capability enforcement, Mandatory Integrity Control (MIC), and kernel Security Reference Monitor token validation. | **A** |

---

## 3. Claim-to-Classification Audit Matrix

| Major Technical Claim | Classification | Confidence | Supporting Evidence |
| :--- | :---: | :--- | :--- |
| `CVE-2026-85046` inline `Array.prototype.sort` polymorphic `elements_kind` root cause & Chrome `152.0.7977.82/.83` fix. | **A** | `High confidence` | `SRC-01`, `SRC-03`, `SRC-06` |
| `CVE-2026-87491` `WasmGetOwnProperty` getter side-effect mismatch escaping V8 Sandbox & Chrome `153.0.8010.36/.37` fix. | **A** | `High confidence` | `SRC-02`, `SRC-04`, `SRC-06` |
| `CVE-2026-85880` Windows ALPC heap buffer overflow (`CWE-122`) remediated in Sept 2026 Patch Tuesday updates. | **A** | `High confidence` | `SRC-05`, `SRC-06` |
| BlueMoon combined all three CVEs across multiple espionage clusters during the Aug–Sept 2026 patch gap, targeting `RtlpCreateServerAcl`. | **B** | `High confidence` | `SRC-07`, `SRC-08` |
| Reference repo `tests/test_hunt_chain.py` fails out-of-the-box with `ImportError` (`time_near` vs `near`). | **A** | `High confidence` | Direct local execution on `SRC-09` (`919a14e4...`) |
| Local development host (`MacBook Pro M4 Pro`, macOS) runs Chrome `144.0.7559.97` (outdated on Stages 1–2; inapplicable on Stage 3). | **A** | `High confidence` | Direct read-only execution of `src/patch_audit.py` |
| Platform-aware baseline auditing, Sysmon JSON/XML parsing, rules `BM-DET-001..004`, SHA-256 hashing, and PII redaction pass **23 / 23** automated regression tests. | **A / B** | `High confidence` | `unittest` & `pytest` suites (`tests/test_*.py`, `23 / 23` passing) |
| `--type=renderer` spawning an external binary (`BM-DET-003`) or `SYSTEM` browser child (`BM-DET-004`) indicates post-escape boundary failure, not CVE proof. | **C** | `High confidence` | `DOC-03`, `DOC-04`, `src/detection.py` |
| Exact heap-grooming coupling from Stage 1 (`CVE-2026-85046`) into Stage 2 (`CVE-2026-87491`) (`HYP-01`). | **D** | `UNVERIFIED` | Raw landing-page exploit script not public |
| Exact `ntoskrnl.exe` binary patch check inside `RtlpCreateServerAcl` (`HYP-03`) and live Windows collector execution. | **D** | `UNVERIFIED` | Closed-source kernel; macOS-only development host |
