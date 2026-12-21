# Authoritative Source Register & Evidence-Confidence Matrix

All claims in **BlueMoon Sentinel** are anchored to the verifiable primary sources below. No URLs, commit hashes, or patch baselines have been fabricated.

---

## 1. Primary Threat Intelligence & Vendor Advisories

| ID | Date | Publisher / Author | Title & URL | Verification Status |
| :--- | :--- | :--- | :--- | :--- |
| `SRC-01` | `2026-09-09` | Proofpoint Threat Research | *Once in a BlueMoon: Multiple State-Aligned Threat Actors Rapidly Adopt Novel Exploit* — https://www.proofpoint.com/us/blog/threat-insight/once-bluemoon-multiple-state-aligned-threat-actors-rapidly-adopt-novel-exploit | Public report cross-referenced (`High confidence`) |
| `SRC-02` | `2026-09-09` | Volexity | *Mind the (Patch) Gap: Multiple Chinese Threat Actors Chain 0-Day Exploits in Chrome & Windows* — https://www.volexity.com/blog/2026/09/09/mind-the-patch-gap-multiple-chinese-threat-actors-chain-0-day-exploits-in-chrome-windows/ | Public report cross-referenced (`High confidence`) |
| `SRC-03` | `2026-08-07` | V8 Project (Jakob Linke) | Upstream Fix for `CVE-2026-85046` / Issue `542403045` (`e0562d87ad9c17042b581582c99237d798572e67`) — https://github.com/v8/v8/commit/e0562d87ad9c17042b581582c99237d798572e67 | Commit SHA, message & changed files verified via GitHub API (`High confidence`) |
| `SRC-04` | `2026-08-11` | V8 Project (Jakob Kummerow) | Upstream Fix for `CVE-2026-87491` / Issue `543557673` (`36079c36283aaf3d0cee0797e46ddc278988f7f2`) — https://github.com/v8/v8/commit/36079c36283aaf3d0cee0797e46ddc278988f7f2 | Commit SHA, message & changed files verified via GitHub API (`High confidence`) |
| `SRC-05` | `2026-09-03` | Google Chrome Releases | Stable Channel Update for Desktop (`152.0.7977.82` Linux / `152.0.7977.83` Windows & macOS) addressing `CVE-2026-85046` | Release version baseline verified (`High confidence`) |
| `SRC-06` | `2026-09-08` | Google Chrome Releases | Stable Channel Update for Desktop (`153.0.8010.36` / `.37`) addressing `CVE-2026-87491` | Release version baseline verified (`High confidence`) |
| `SRC-07` | `2026-09-08` | Microsoft Security Response Center (MSRC) | *CVE-2026-85880 — Windows ALPC Elevation of Privilege Vulnerability* — https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-85880 | Advisory & September 2026 Patch Tuesday scope verified (`High confidence`) |
| `SRC-08` | `2026-10-13` | Reference Repository (`AmpedWasTaken`) | *BlueMoon-Windows-Exploit-Chain* (Commit `919a14e45da7bac4fa7dc8bc9d0ffe8e5fcd9b55`) — https://github.com/AmpedWasTaken/BlueMoon-Windows-Exploit-Chain | Cloned locally to `reference/source/` (excluded from Git) and audited in full (`High confidence`) |

---

## 2. Architecture & Defensive Engineering Documentation

| ID | Publisher | Topic & Reference URL |
| :--- | :--- | :--- |
| `DOC-01` | Chromium / V8 Security | *V8 Sandbox Design & Pointer Compression / External Pointer Table* — https://v8.dev/blog/sandbox and https://chromium.googlesource.com/v8/v8/+/main/src/sandbox/README.md |
| `DOC-02` | Chromium Project | *Site Isolation Architecture* — https://www.chromium.org/Home/chromium-security/site-isolation/ |
| `DOC-03` | Chromium Project | *Windows Sandbox Design (AppContainer, Integrity Levels, Job Objects & Mojo Broker)* — https://chromium.googlesource.com/chromium/src/+/main/docs/design/sandbox.md |
| `DOC-04` | Microsoft Learn | *Sysinternals Sysmon Event ID 1 (Process Creation) Schema* — https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon |
| `DOC-05` | Microsoft Learn | *Windows Access Tokens, Mandatory Integrity Control, and AppContainer Isolation* — https://learn.microsoft.com/en-us/windows/win32/secauthz/appcontainer-isolation |

---

## 3. Master Evidence-Confidence Matrix

| Major Research Claim | Epistemic Category | Confidence Label | Supporting Sources / Local Evidence |
| :--- | :--- | :--- | :--- |
| BlueMoon chained `CVE-2026-85046`, `CVE-2026-87491`, and `CVE-2026-85880` in late Aug–Sept 2026 campaigns. | **A. Public Fact** | `High confidence` | `SRC-01`, `SRC-02`, `SRC-08` |
| `CVE-2026-85046` stems from mixed `elements_kind` unioning in inlined `Array.prototype.sort` (`Maglev`/`TurboFan`). | **A. Public Fact** | `High confidence` | `SRC-03` (`e0562d87...`), `SRC-05` |
| `CVE-2026-87491` stems from `WasmGetOwnProperty` invoking JS getters despite a no-side-effect compiler contract. | **A. Public Fact** | `High confidence` | `SRC-04` (`36079c36...`), `SRC-06` |
| `CVE-2026-85880` is a heap buffer overflow in Windows ALPC (`RtlpCreateServerAcl`) fixed in Sept 2026 updates. | **A. Public Fact** | `High confidence` | `SRC-01`, `SRC-02`, `SRC-07` |
| Reference repo `tests/test_hunt_chain.py` fails out-of-the-box due to `time_near` vs `near` symbol mismatch. | **B. Reproduced Observation** | `High confidence` | Local test run against `SRC-08` (`919a14e4...`) |
| Local macOS host runs `Darwin 27.2.1` (`arm64`) with Chrome `144.0.7559.97` (below Sept 2026 baselines). | **B. Reproduced Observation** | `High confidence` | `src/patch_audit.py` read-only execution (`reports/automated-assessment.json`) |
| Offline JSON & XML Sysmon parsing and rules `BM-DET-001..004` pass 22 automated regression tests. | **B. Reproduced Observation** | `High confidence` | `unittest` & `pytest` runs (`tests/test_*.py`) |
| `--type=renderer` spawning an external child process indicates renderer sandbox containment failure. | **C. Technical Interpretation** | `High confidence` | `DOC-03`, `config/detection_rules.json` (`BM-DET-003`) |
| Exact memory grooming coupling Stage 1 into Stage 2 inside the unreleased BlueMoon landing page. | **D. Unverified Hypothesis** | `Unverified` | Raw exploit kit landing page not publicly released |
| Live Windows kernel ALPC behavior and live Windows PowerShell collector execution. | **D. Unverified on macOS** | `Unverified` | Host OS is macOS; no Windows VM test claimed |
