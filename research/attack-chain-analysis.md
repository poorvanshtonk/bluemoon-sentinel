# BlueMoon Exploit-Chain Analysis

This document analyzes how the three publicly reported stages of the **BlueMoon** exploit chain interconnect, what each stage requires from its predecessor, and which transitions are publicly documented versus inferred.

---

## 1. Annotated Exploit-Chain Diagram

```mermaid
flowchart TD
    U["Untrusted Web Delivery (Watering Hole / Redirect Link)"]
    W["Stage 0: Web Worker Environment Fingerprinting (Documented: Proofpoint/Volexity)"]
    S1["Stage 1: CVE-2026-85046 V8 Array.prototype.sort Type Confusion (Documented + Upstream Commit Verified)"]
    P1["Capability: Intra-Sandbox V8 Heap Read/Write (Documented / High Confidence)"]
    S2["Stage 2: CVE-2026-87491 V8 WasmGetOwnProperty Side-Effect Mismatch (Documented + Upstream Commit Verified)"]
    P2["Capability: V8 Heap Sandbox Escape -> Native Code Execution in Renderer (Documented / High Confidence)"]
    S3["Stage 3: CVE-2026-85880 Windows ALPC Heap Buffer Overflow (Documented MSRC + Threat Reports)"]
    P3["Capability: Kernel Privilege Escalation -> Sandbox Breakout / SYSTEM Context (Documented / High Confidence)"]
    FO["Follow-On: Transition to Privileged Browser Context & Operator Payload Delivery (Campaign-Dependent / Inferred Details)"]

    U --> W
    W -->|"Target matches Windows + Chromium profile"| S1
    S1 -->|"Crosses JS type-safety boundary"| P1
    P1 -->|"Supplies controlled heap state (Inferred Coupling)"| S2
    S2 -->|"Crosses V8 Heap Sandbox boundary"| P2
    P2 -->|"Invokes reachable ALPC/WNF syscalls from Ring 3"| S3
    S3 -->|"Crosses User/Kernel & AppContainer boundaries"| P3
    P3 -->|"Spawns or injects post-compromise stage"| FO
```

---

## 2. Inter-Stage Dependencies & Preconditions

| Transition | Required Input from Previous Stage | Output Capability Provided | Epistemic Status & Confidence |
| :--- | :--- | :--- | :--- |
| **Delivery → Stage 1** | Victim loads attacker-controlled HTML/JS in an unpatched Chromium browser (`< 152.0.7977.83`). | Execution of attacker JS inside a Site-Isolated renderer V8 isolate; Web Worker fingerprints OS/browser. | **(A) Documented Fact** (`High confidence`) |
| **Stage 1 → Stage 2** | Intra-cage V8 memory corruption primitive (`CVE-2026-85046`) or direct Wasm/JS state manipulation in `< 153.0.8010.36`. | Out-of-bounds write escaping the V8 Heap Sandbox into native renderer virtual memory (`CVE-2026-87491`). | **(A) Both CVEs documented in chain**; **(D) Exact coupling mechanics unverified** without raw kit sample (`Medium confidence`) |
| **Stage 2 → Stage 3** | Arbitrary native Ring 3 execution inside the sandboxed Windows renderer process (`chrome.exe --type=renderer`). | Direct invocation of Windows `ntdll` ALPC/WNF system calls that are unreachable from pure JavaScript/WebAssembly. | **(A)/(C) Documented & Architecturally Necessary** (`High confidence`) |
| **Stage 3 → Follow-On** | Kernel pool corruption in `RtlpCreateServerAcl` (`CVE-2026-85880`) elevating token privileges (e.g., enabling `SeDebugPrivilege` or `SYSTEM` token). | Escape from Untrusted/AppContainer restrictions to interact with privileged browser/OS processes and deploy payloads. | **(A) Reported by Proofpoint/Volexity**; **(C) Telemetry varies by operator payload** (`Medium-High confidence`) |

---

## 3. Why All Three Stages Were Necessary

1. **Why Stage 1 alone is insufficient:** Modern Chromium isolates the V8 heap inside a pointer-compressed sandbox (`V8 Sandbox`) where external pointers live in type-tagged out-of-sandbox tables (`ExternalPointerTable`, `TrustedPointerTable`). Corrupting JS objects inside the cage no longer trivially yields native instruction-pointer control.
2. **Why Stage 1 + Stage 2 alone are insufficient:** Even with native Ring 3 instruction execution inside `chrome.exe --type=renderer`, Windows enforces an Untrusted/AppContainer token, a restricted Job object, alternate desktop/window station isolation, and Win32k syscall lockdown. The compromised renderer cannot write arbitrary files to disk, install persistence, or open handles to Medium/High-integrity processes.
3. **Why Stage 3 requires Stages 1 + 2:** `CVE-2026-85880` is a local kernel syscall vulnerability (`Attack Vector: Local`), not a remotely reachable network protocol bug. Without native code execution inside a local process, a remote website has no mechanism to craft malformed ALPC kernel calls.

---

## 4. Telemetry Mapping Across the Chain

| Chain Phase | Observable Host / Endpoint Signal | BlueMoon Sentinel Coverage |
| :--- | :--- | :--- |
| **Pre-Execution Exposure** | Outdated Chromium (`< 153.0.8010.36`) or missing September 2026 Windows cumulative update. | `src/patch_audit.py` (`audit` & `run` commands) |
| **Stages 1–2 (In-Memory Renderer)** | Generally invisible to Sysmon Event ID 1 unless renderer crashes (`Windows Error Reporting` / Chrome `crashpad_handler.exe`). | Documented visibility gap (`docs/limitations.md`) |
| **Stage 3 / Post-Escape Follow-On** | Anomalous child processes spawned from `--type=renderer`, elevated/SYSTEM children of `chrome.exe`/`msedge.exe`, or browser-initiated command shells and transfer tools. | `src/telemetry.py` + `src/detection.py` (`BM-DET-001` through `BM-DET-004`) |
