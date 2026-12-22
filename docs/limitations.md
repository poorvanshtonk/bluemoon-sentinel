# Technical Limitations, Environment Honesty & Unverified Hypotheses

In keeping with strict defensive research integrity, this document clearly distinguishes what was validated locally on macOS, what relies on static source/fixture analysis, and what remains unvalidated on Windows or unverified in public sources.

---

## 1. Validation Honesty Matrix

- **Primary Development Hardware & OS:** MacBook Pro (M4 Pro), macOS (`Darwin 27.2.1`, `arm64`), local Python `3.15.2` (with CI matrix coverage for Python `3.11` and `3.12`).

| Component / Claim Area | Validation Status | Explanation |
| :--- | :--- | :--- |
| Local macOS OS & Chrome `Info.plist` version audit | **macOS-verified** | Executed read-only on local M4 Pro host (`Chrome 144.0.7559.97`). |
| Sysmon JSON/NDJSON/XML parser, `BM-DET-001..004`, SHA-256 & PII redaction | **Synthetic fixture validation** | Verified across 23 automated `unittest`/`pytest` tests and synthetic fixtures. |
| V8 root-cause and changed-file analysis (`e0562d87` & `36079c36`) | **Static source analysis** | Verified directly against upstream `v8/v8` Git commits and official Chrome release advisories. |
| `scripts/windows/collect_inventory.ps1` & `export_sysmon_events.ps1` | **Windows-only (not yet validated)** | Read-only PowerShell scripts written for Windows endpoints; **never executed or claimed verified on macOS**. |
| Windows ALPC kernel (`RtlpCreateServerAcl`) & AppContainer runtime behavior | **Unverified live** | No Windows kernel debugging, `ntoskrnl.exe` binary diffing, or live exploit testing performed. |

---

## 2. Telemetry & Baseline Limitations

1. **Sysmon Event ID 1 In-Memory Blind Spot:** Process-creation logs cannot observe in-memory V8 heap corruption (`CVE-2026-85046`), V8 sandbox escape (`CVE-2026-87491`), or kernel token elevation (`CVE-2026-85880`) unless the post-compromise payload spawns a child process. Fileless reflective injection into an existing browser broker requires kernel ETW or EDR memory/handle telemetry.
2. **Windows Cumulative Update Supersedence:** Monthly Windows cumulative updates supersede prior KBs. When a September 2026 KB is absent from a partial `Get-HotFix` export, `src/patch_audit.py` returns `unknown_requires_kb_verification` rather than falsely declaring the endpoint vulnerable from its major OS build number (`19045`, `22000`).
3. **Closed-Source Kernel & Missing Attacker Samples:** Microsoft does not publish `ntoskrnl.exe` source diffs, and neither Proofpoint nor Volexity published the raw BlueMoon landing-page JavaScript, WebAssembly binary, or ALPC LPE binary.

---

## 3. Register of Unverified Technical Hypotheses (`Classification D — UNVERIFIED`)

| ID | Hypothesis | Status & Rationale |
| :--- | :--- | :--- |
| `HYP-01` | BlueMoon's landing page used Stage 1 (`CVE-2026-85046`) intra-sandbox heap read/write primitives to construct or stabilize the WebAssembly/accessor state triggered in Stage 2 (`CVE-2026-87491`). | **`UNVERIFIED` (`D`)** — Both CVEs were observed together by Proofpoint and Volexity, but raw landing-page scripts are not publicly available to confirm exact heap coupling. |
| `HYP-02` | Multiple state-aligned espionage clusters (`TA412`, `UTA0560`, `UTA0565`) sourced BlueMoon from a shared exploit developer or broker monitoring public V8 Git commits during the August 2026 patch gap. | **`UNVERIFIED` (`D`)** — Assessed as plausible by primary threat researchers given 1-week cross-actor adoption, but author attribution remains unconfirmed. |
| `HYP-03` | Microsoft's September 2026 cumulative update fixes `CVE-2026-85880` by adding explicit ACL buffer size/overflow validation inside `RtlpCreateServerAcl` prior to kernel pool allocation/copy. | **`UNVERIFIED` (`D`)** — Consistent with MSRC `CWE-122` metadata and Volexity naming `RtlpCreateServerAcl`, but binary patch diffing of `ntoskrnl.exe` was not performed. |
