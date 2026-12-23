# Browser-to-Windows Security Boundaries Analysis

This document examines the four defensive isolation layers relevant to the BlueMoon exploit chain at both a conceptual and implementation level: **Site Isolation**, **V8 Heap Sandbox**, **Renderer Sandboxing & Browser Broker (Mojo IPC)**, and the **Windows Kernel Security Boundary**.

---

## 1. Layered Trust-Boundary Architecture

```mermaid
flowchart LR
    subgraph Ring3_Untrusted["Ring 3: Renderer Process (AppContainer / Untrusted IL)"]
        JS["Untrusted JS / Wasm Code"]
        V8S["V8 Heap Sandbox (4 GB Compressed Cage + Out-of-Sandbox Pointer Tables)"]
        RN["Native Renderer Runtime (Blink / V8 C++ / ntdll)"]
        JS -->|"Boundary 1: JS/Wasm Type Safety"| V8S
        V8S -->|"Boundary 2: V8 Sandbox Indirection"| RN
    end

    subgraph Ring3_User["Ring 3: Browser Broker Process (Medium IL)"]
        MOJO["Mojo IPC Validation Gatekeeper"]
        NET["Network / Disk / Profile Access"]
        MOJO --> NET
    end

    subgraph Ring0["Ring 0: Windows Executive (ntoskrnl.exe)"]
        ALPC["ALPC / Security Reference Monitor (Token & ACL Enforcement)"]
        SYS["SYSTEM / Kernel Address Space"]
        ALPC --> SYS
    end

    RN -->|"Boundary 3a: Mojo IPC"| MOJO
    RN -->|"Boundary 3b: Permitted Syscalls"| ALPC
```

---

## 2. Boundary-by-Boundary Implementation Analysis

### Boundary 1 & Cross-Origin Containment: Site Isolation (`Classification A`)
- **Mechanism:** Chromium dedicates separate OS renderer processes to distinct `eTLD+1` sites (`Site Isolation`), even across cross-site `<iframe>` embeds, backed by Cross-Origin Read Blocking (CORB / ORB) in the network service (`High confidence`).
- **Effect on Threat Model:** Prevents a renderer compromised solely at Stage 1 or Stage 2 from reading cross-origin session cookies, credentials, or DOM data belonging to other open tabs.
- **Why Stage 3 Bypasses It (`Classification C`):** Once `CVE-2026-85880` elevates privileges to `NT AUTHORITY\SYSTEM` (or enables `SeDebugPrivilege`), OS-level process separation between sites collapses because `SYSTEM` can inspect all user-mode browser memory and local profile databases (`High confidence`).

### Boundary 2: The V8 Heap Sandbox (`Classification A`)
- **Mechanism:** Assumes an attacker already possesses arbitrary read/write *inside* the V8 heap (such as via `CVE-2026-85046`). V8 confines heap objects to a dedicated virtual address reservation using 32-bit **Pointer Compression** (`FullAddr = CageBase + Offset32`) and replaces raw 64-bit pointers to external C++ objects or JIT code with indices into out-of-sandbox tables (**External Pointer Table**, **Trusted Pointer Table**, **Code Pointer Table**) protected by bitwise type tags (`High confidence`).
- **Effect on Threat Model:** Neutralizes single-bug V8 type-confusion exploits by preventing intra-heap corruption from forming arbitrary 64-bit native pointers outside the cage.
- **How Stage 2 Crosses It (`Classification A`):** Compiler/runtime bugs that violate side-effect contracts in trusted WebAssembly paths (`CVE-2026-87491` in `WasmGetOwnProperty`, fixed in commit `36079c36`) escape spatial containment into native Ring 3 renderer execution.

### Boundary 3a: Windows Renderer Sandbox & Browser Broker (`Classification A`)
- **Mechanism:** On Windows, Chromium spawns renderers (`--type=renderer`) with restricted access tokens (**Untrusted / Low Integrity Level** and **AppContainer** capability profiles), a restrictive Job object (blocking child process spawning via `JOB_OBJECT_LIMIT_ACTIVE_PROCESS`), alternate desktop/window station isolation, and `MITIGATION_WIN32K_DISABLE` (`High confidence`). Legitimate disk, network, or UI requests must pass over **Mojo IPC** to the Medium-IL **Browser Broker**, which validates parameters before acting.
- **Effect on Threat Model (`Classification C`):** Forces an attacker with native renderer execution to either exploit a Mojo IPC broker vulnerability *or* attack a remaining reachable `ntoskrnl.exe` syscall directly.

### Boundary 3b: Windows Kernel & ALPC Subsystem (`Classification A / B`)
- **Mechanism:** The Windows Security Reference Monitor enforces Mandatory Integrity Control (MIC) and discretionary ACLs (`DACLs`) in Ring 0. Even under Win32k syscall lockdown, core NT Executive calls in `ntoskrnl.exe`—including ALPC port/message operations required for Mojo transport and OS runtime coordination—remain callable from Ring 3 (`High confidence`).
- **How Stage 3 Crosses It (`Classification A / B`):** `CVE-2026-85880` triggers a heap buffer overflow in ALPC server ACL handling (`RtlpCreateServerAcl`), corrupting kernel pool memory in Ring 0 to elevate token privileges and defeat both AppContainer and Integrity Level containment.

---

## 3. Defense-in-Depth Mitigation Impact Matrix

| Security Control | Effect on Stage 1 (`CVE-2026-85046`) | Effect on Stage 2 (`CVE-2026-87491`) | Effect on Stage 3 (`CVE-2026-85880`) |
| :--- | :--- | :--- | :--- |
| **Disable V8 JIT / WebAssembly (`JavaScriptJitAllowed=false`)** | **Blocks** `Maglev`/`TurboFan` inline sort optimization (`Classification C`) | **Blocks** Wasm/`Turboshaft` optimization path (`Classification C`) | Indirectly removes remote browser delivery vector |
| **Site Isolation** | Limits impact to current origin | Limits native renderer access to current site | Bypassed once Ring 0 LPE succeeds |
| **V8 Heap Sandbox** | Contains intra-cage memory R/W | Target boundary crossed by Stage 2 | N/A (Ring 0) |
| **Renderer AppContainer + Win32k Lockdown** | Contains renderer | Blocks `win32kfull.sys` kernel attack surface | Does **not** block core `ntoskrnl.exe` ALPC syscalls |
| **Chrome `>= 153.0.8010.37` (Win/Mac) / `.36` (Linux) + Sept 2026 Windows KB** | **Remediated (`A`)** | **Remediated (`A`)** | **Remediated (`A`)** |
