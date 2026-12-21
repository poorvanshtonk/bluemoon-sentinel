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

### Boundary 1 & Cross-Origin Containment: Site Isolation
- **Mechanism:** Chromium dedicates separate OS renderer processes to distinct eTLD+1 sites (`Site Isolation`), even across cross-site `<iframe>` embeds, backed by Cross-Origin Read Blocking (CORB / ORB) in the network service (`High confidence`).
- **Effect on Threat Model:** Prevents a renderer compromised solely at Stage 1/2 from reading cross-origin session cookies, credentials, or DOM data belonging to other open tabs (e.g., corporate SSO or banking sessions).
- **Why BlueMoon Bypasses It:** Once Stage 3 (`CVE-2026-85880`) elevates privileges to `SYSTEM` or accesses the Medium-IL Browser Broker process, OS-level process separation between sites collapses because `SYSTEM` / `SeDebugPrivilege` can inspect all user-mode browser memory and cookie stores (`High confidence`).

### Boundary 2: The V8 Heap Sandbox
- **Mechanism:** Assumes an attacker already possesses arbitrary read/write *inside* the V8 heap (such as via `CVE-2026-85046`). V8 confines heap objects to a contiguous virtual reservation using 32-bit **Pointer Compression** (`FullAddr = CageBase + Offset32`) and replaces raw 64-bit pointers to C++ objects or JIT code with indices into out-of-sandbox tables (**External Pointer Table**, **Trusted Pointer Table**, **Code Pointer Table**) protected by bitwise type tags (`High confidence`).
- **Effect on Threat Model:** Neutralizes single-bug V8 type-confusion exploits by preventing intra-heap corruption from forming arbitrary 64-bit pointers outside the cage.
- **How Stage 2 Crosses It:** Compiler/runtime bugs that violate invariants *outside* the compressed heap or corrupt trusted WebAssembly dispatch assumptions (`CVE-2026-87491` in `WasmGetOwnProperty`) escape spatial containment into native renderer execution (`High confidence`).

### Boundary 3a: Windows Renderer Sandbox & Browser Broker (Mojo IPC)
- **Mechanism:** On Windows, Chromium spawns renderers (`--type=renderer`) with restricted tokens (**Untrusted / Low Integrity Level** and **AppContainer** capability profiles), a restrictive Job object (blocking child process creation via `JOB_OBJECT_LIMIT_ACTIVE_PROCESS` when active), alternate desktops, and `MITIGATION_WIN32K_DISABLE` (`High confidence`). Any legitimate file, network, or clipboard operation must be requested over **Mojo IPC** to the Medium-IL **Browser Broker**, which validates parameters before acting.
- **Effect on Threat Model:** Forces an attacker with native renderer RCE to either find a logic/memory flaw in a Mojo broker handler *or* attack a remaining reachable Windows kernel syscall directly.

### Boundary 3b: Windows Kernel & ALPC Subsystem
- **Mechanism:** The Windows Security Reference Monitor enforces Mandatory Integrity Control (MIC) and discretionary ACLs (`DACLs`) in Ring 0. Even under Win32k syscall lockdown, core NT Executive calls in `ntoskrnl.exe`—including ALPC port/message operations required for Mojo transport and OS runtime coordination—remain callable from Ring 3 (`High confidence`).
- **How Stage 3 Crosses It:** `CVE-2026-85880` exploits a heap buffer overflow in ALPC server ACL handling (`RtlpCreateServerAcl`), corrupting kernel pool memory in Ring 0 to elevate token privileges and defeat both AppContainer and Integrity Level containment (`High confidence`).

---

## 3. Defense-in-Depth Mitigation Impact Matrix

| Security Control | Effect on Stage 1 (`CVE-2026-85046`) | Effect on Stage 2 (`CVE-2026-87491`) | Effect on Stage 3 (`CVE-2026-85880`) |
| :--- | :--- | :--- | :--- |
| **Disable V8 JIT / WebAssembly (Enterprise Policy / V8less)** | **Blocks** Maglev/TurboFan inline sort optimization path (`High confidence`) | **Blocks** Wasm/Turboshaft optimization path (`High confidence`) | Indirectly prevents remote delivery via browser |
| **Site Isolation** | Limits impact to current origin | Limits native renderer access to current site | Bypassed once kernel LPE succeeds |
| **V8 Heap Sandbox** | Contains intra-cage memory R/W | Target boundary defeated by Stage 2 | N/A (Ring 0) |
| **Renderer AppContainer + Win32k Lockdown** | Contains renderer | Blocks Win32k (`win32kfull.sys`) kernel surface | Does **not** block core `ntoskrnl.exe` ALPC syscalls |
| **Chrome `>= 153.0.8010.36` + Sept 2026 Windows KB** | **Remediated** | **Remediated** | **Remediated** |
