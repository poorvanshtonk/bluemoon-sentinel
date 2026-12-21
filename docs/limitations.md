# Technical Limitations & Unverified Hypotheses

In keeping with strict research integrity standards, this document enumerates what **BlueMoon Sentinel** cannot verify in the current environment and lists all remaining unverified hypotheses.

---

## 1. Platform & Environment Limitations

1. **macOS Research Host (`Darwin 27.2.1`, `arm64`):**
   - All automated tests (`unittest` and `pytest`), CLI runs, and SHA-256 evidence captures were executed on macOS.
   - macOS testing validates Python parsing, version comparison, V8 Git commit provenance logic, PII redaction, report generation, and local macOS Chrome version detection (`144.0.7559.97`).
   - **macOS testing does NOT validate Windows kernel ALPC behavior, Windows AppContainer token enforcement, MSVC compilation of `win_chain_audit.cpp`, or live execution of `scripts/windows/*.ps1`.** Those Windows-specific scripts are explicitly separated and marked unverified on this host.
2. **No Vulnerable Browser or Kernel Builds Compiled/Executed:**
   - Compiling historical pre-patch V8 (`d8`) or debugging an unpatched Windows kernel VM was intentionally omitted in favor of safe, read-only upstream patch analysis and offline telemetry regression testing.

---

## 2. Source & Visibility Limitations

1. **Closed-Source Windows Kernel Patch (`CVE-2026-85880`):**
   - Unlike `CVE-2026-85046` and `CVE-2026-87491` (whose full C++/Torque diffs and regression tests are public in `v8/v8`), Microsoft does not publish source code diffs for `ntoskrnl.exe` (`RtlpCreateServerAcl`). Our analysis of Stage 3 relies on MSRC's official advisory and incident-response findings from Proofpoint and Volexity.
2. **No In-the-Wild Exploit Kit Samples Publicly Released:**
   - Neither Proofpoint nor Volexity published the raw BlueMoon HTML/JavaScript landing page, WebAssembly blob, or kernel LPE binary.
3. **Cumulative Update Supersedence in Offline Windows Inventories:**
   - Because monthly Windows cumulative updates supersede earlier KBs, an endpoint patched in October–December 2026 may list a newer KB ID not present in a static September 2026 KB list. `src/patch_audit.py` therefore conservatively reports `unknown_requires_kb_verification` rather than falsely claiming the host is vulnerable.
4. **In-Memory Post-Exploitation Blind Spot in Process-Creation Logs:**
   - Sysmon Event ID 1 (`src/telemetry.py` and `src/detection.py`) captures child process creation. If an exploit chain elevates privileges in Ring 0 and injects entirely in-memory into an existing browser broker process without spawning any child executable (`cmd.exe`, `powershell.exe`, `curl.exe`), process-creation rules alone will not detect it; kernel ETW or EDR memory/handle telemetry is required.

---

## 3. Register of Unverified Hypotheses (Category D)

| ID | Hypothesis | Why Unverified |
| :--- | :--- | :--- |
| `HYP-01` | BlueMoon's landing page used Stage 1 (`CVE-2026-85046`) intra-cage read/write primitives specifically to construct or stabilize the object/Wasm state consumed by Stage 2 (`CVE-2026-87491`). | Plausible architectural coupling, but raw landing-page JS/Wasm artifacts are unavailable in public reporting. |
| `HYP-02` | Multiple state-aligned clusters (`TA412`, `UTA0560`, `UTA0565`) obtained BlueMoon from a shared quartermaster or exploit broker monitoring public Chromium commits during the August 2026 patch gap. | Assessed as likely by Proofpoint and Volexity based on rapid 1-week adoption, but developer attribution remains unconfirmed publicly. |
| `HYP-03` | The September 2026 Windows update resolves `CVE-2026-85880` by validating buffer length / ACL size calculations inside `RtlpCreateServerAcl` prior to pool copy. | Consistent with `CWE-122` advisory metadata and Volexity naming `RtlpCreateServerAcl`, but binary patch diffing of `ntoskrnl.exe` was not performed. |
