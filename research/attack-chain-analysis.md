# BlueMoon Exploit-Chain & Version-Intersection Analysis

This document traces the technical progression across all three stages of the **BlueMoon** exploit chain, maps prerequisites and trust boundaries at every stage transition, separates verified evidence (`A`/`B`) from technical inferences (`C`) and unverified hypotheses (`D`), and defines the three-CVE version-intersection model implemented in `src/patch_audit.py`.

---

## 1. Annotated Exploit-Chain Progression

```mermaid
flowchart TD
    U["Untrusted Web Delivery (Watering Hole / Redirect Link)"]
    W["Stage 0: Web Worker Target Fingerprinting [Classification B: Proofpoint/Volexity]"]
    S1["Stage 1: CVE-2026-85046 V8 JIT Array.prototype.sort Type Confusion [Classification A: Commit e0562d87]"]
    P1["State: Intra-Sandbox V8 Heap Read/Write (Contained by V8 Heap Sandbox)"]
    S2["Stage 2: CVE-2026-87491 V8 WasmGetOwnProperty Side-Effect Mismatch [Classification A: Commit 36079c36]"]
    P2["State: Native Ring 3 Code Execution in Renderer (Contained by AppContainer & Site Isolation)"]
    S3["Stage 3: CVE-2026-85880 Windows ALPC RtlpCreateServerAcl Heap Overflow [Classification A/B: MSRC & Volexity]"]
    P3["State: Ring 0 Privilege Escalation -> NT AUTHORITY\\SYSTEM / Sandbox Breakout"]
    FO["Follow-On: Privileged Browser Transition & Stage-Two Payload Retrieval [Classification B/C]"]

    U --> W
    W -->|"Matches unpatched Chromium + Windows build"| S1
    S1 -->|"Crosses JS type-safety boundary"| P1
    P1 -->|"HYP-01 [Classification D: UNVERIFIED heap coupling]"| S2
    S2 -->|"Crosses V8 Heap Sandbox boundary"| P2
    P2 -->|"Invokes reachable ntdll ALPC/WNF syscalls"| S3
    S3 -->|"Crosses AppContainer & User/Kernel Ring 0 boundary"| P3
    P3 -->|"Spawns or injects post-compromise stage"| FO
```

---

## 2. Stage-by-Stage Transition & Epistemic Breakdown

| Stage Transition | Required Preconditions | Security Boundary Crossed | Epistemic Classification & Distinction |
| :--- | :--- | :--- | :--- |
| **Delivery → Stage 1** (`CVE-2026-85046`) | Victim visits malicious link in Chromium `< 152.0.7977.82` with JIT (`Maglev`/`TurboFan`) active; Web Worker fingerprints OS/browser. | **JavaScript Type Safety** (heap pointers confused with `PACKED_SMI_ELEMENTS` inside V8 cage). | **A (Directly Verified):** V8 commit `e0562d87` & Chrome advisory `2026-09-03`.<br>**B (Corroborated):** Web Worker fingerprinting reported by Proofpoint/Volexity. |
| **Stage 1 → Stage 2** (`CVE-2026-87491`) | Chromium `< 153.0.8010.36` with WebAssembly/`Turboshaft` enabled; `WasmGetOwnProperty` invokes JS getter violating no-write descriptor. | **V8 Heap Sandbox** (escapes 32-bit pointer-compressed cage into native Ring 3 renderer execution). | **A (Directly Verified):** V8 commit `36079c36` & Chrome 153 advisory `2026-09-08`.<br>**D (`UNVERIFIED` — `HYP-01`):** Exact heap-grooming dependency of Stage 2 on Stage 1 inside the unreleased landing page. |
| **Stage 2 → Stage 3** (`CVE-2026-85880`) | Arbitrary native Ring 3 execution inside `chrome.exe --type=renderer` on Windows lacking Sept 2026 cumulative updates. | **Windows Renderer AppContainer & User/Kernel (Ring 3 → Ring 0)** via ALPC `RtlpCreateServerAcl`. | **A (Directly Verified):** MSRC `CVE-2026-85880` (`Local` vector, `CWE-122`).<br>**B (Corroborated):** `RtlpCreateServerAcl` / WNF usage noted by Volexity/Proofpoint.<br>**C (Inference):** Native execution from Stage 2 is architecturally mandatory to invoke ALPC syscalls. |
| **Stage 3 → Follow-On** | Elevated kernel token (`SYSTEM` / `SeDebugPrivilege`) bypassing Mandatory Integrity Control and Job limits. | **Process / Session Isolation** (collapses Site Isolation and Medium-IL broker separation on host). | **B (Corroborated):** Post-LPE browser injection and payload delivery observed in campaigns.<br>**C (Inference):** Observable via Sysmon Event ID 1 only when child processes are spawned (`BM-DET-001..004`). |

---

## 3. Three-CVE Version Intersection Assessment

A system's exposure to the **complete BlueMoon browser-to-SYSTEM exploit chain** cannot be inferred from a single version check. Full chain traversal requires the simultaneous **intersection** of unpatched states across all three stages (`evaluate_chain_intersection` in `src/patch_audit.py`):

$$\text{Full Chain Exposure} \iff (\text{OS} = \text{Windows}) \land (\text{Chrome} < 152.0.7977.83) \land (\text{Chrome} < 153.0.8010.37) \land (\text{Sept 2026 Windows KB Missing})$$

| Target Scenario | Stage 1 (`85046`) | Stage 2 (`87491`) | Stage 3 (`85880`) | Joint Chain Verdict (`src/patch_audit.py`) | Technical Interpretation (`C`) |
| :--- | :---: | :---: | :---: | :--- | :--- |
| **macOS / Linux with Chrome `144.0.7559.97`** | Outdated | Outdated | Not Applicable | `partial_browser_exposure_non_windows_host` | Browser V8 flaws exist locally and require patching, but Windows ALPC kernel escalation cannot execute on macOS/Linux. |
| **Windows 11 (`22000`), Chrome `152.0.7977.60`, Pre-Sept KB list only** | Outdated | Outdated | Unknown (KB Unverified) | `browser_stages_outdated_kernel_kb_unverified` | Browser stages are exposed, but absent KBs in a truncated hotfix list may reflect rollup supersedence; manual UBR/MSRC check required. |
| **Windows 11, Chrome `152.0.7977.82` (Split `.82/.83` floor)** | Ambiguous Split Rollout | Outdated | Unpatched / Unknown | `browser_stages_outdated_kernel_kb_unverified` | `.82` is fixed on Linux, but Windows requires `.83` to avoid false negatives across split `.82/.83` tracks. |
| **Windows 11, Chrome `152.0.7977.83` (Sept 3–7 window)** | **Patched** | Outdated | Unpatched / Unknown | `partial_exposure_stage1_patched_stage2_outdated` | Stage 1 meets the Windows `.83` target (breaking the exact 3-CVE chain), while Stage 2 remains exposed until `153.0.8010.37`. |
| **Windows 11 + `KB5122882` + Chrome `>= 153.0.8010.37`** | **Patched** | **Patched** | **Patched** | `chain_remediated_all_stages_patched` | All three stages meet verified platform-specific vendor baselines. |

---

## 4. Preserved Unverified Hypotheses (`Classification D — UNVERIFIED`)

- **`HYP-01` (Stage 1 → Stage 2 Coupling):** Whether BlueMoon's closed-source exploit script strictly depended on `CVE-2026-85046` intra-cage primitives to construct the `WasmGetOwnProperty` state for `CVE-2026-87491`, or bundled Stage 1 to stabilize memory addresses across Chrome versions, remains **`UNVERIFIED`** because no primary source published the raw landing-page exploit code.
- **`HYP-03` (Closed-Source `ntoskrnl.exe` Diff):** Exact pool-allocation bounds checks added inside `RtlpCreateServerAcl` by Microsoft's September 2026 update remain **`UNVERIFIED`** without binary patch diffing on a Windows workstation.
