# Defender Mitigation, Containment & Non-Exploiting Remediation Guide

This guide translates the BlueMoon exploit-chain analysis into actionable engineering controls, incident-response priorities, and safe remediation verification steps.

---

## 1. Preventive Mitigations by Attack Stage

### Browser Tier (`CVE-2026-85046` & `CVE-2026-87491`)
1. **Rapid Patch-Gap Closure (`High priority`):**
   - Enforce automated Chromium browser updates via enterprise MDM (Intune, Jamf, Google Workspace Chrome Enterprise) to **Google Chrome `>= 153.0.8010.36`** (and equivalent Microsoft Edge / Chromium baselines), with mandatory browser relaunch deadlines within 24–48 hours of zero-day releases.
2. **JIT & WebAssembly Attack-Surface Reduction (`Medium-High priority`):**
   - Both `CVE-2026-85046` (`Maglev`/`TurboFan` inline sort) and `CVE-2026-87491` (`Turboshaft` / WebAssembly `WasmGetOwnProperty`) depend on JIT/WebAssembly optimization pipelines.
   - For high-risk user personas (executives, NGO/diplomatic staff, administrators), apply Chrome Enterprise policy `JavaScriptJitAllowed = false` (or `DefaultJavaScriptJitSetting = 2` for untrusted origins, preserving allowlisted internal SaaS domains).
3. **Preserve Mandatory Isolation Controls:**
   - Prohibit `--no-sandbox` and `--disable-site-isolation-trials` command-line flags across enterprise endpoints; ensure Windows Renderer **AppContainer** and **Renderer Code Integrity** policies remain enabled.

### Operating System Tier (`CVE-2026-85880`)
1. **September 2026+ Windows Cumulative Updates (`High priority`):**
   - Deploy Microsoft's September 2026 or later cumulative security updates across all Windows 10, Windows 11, and Windows Server endpoints and enforce system reboot completion so the patched `ntoskrnl.exe` ALPC subsystem is loaded.
2. **Application Control & Egress Hardening:**
   - Enforce Windows Defender Application Control (WDAC) or AppLocker policies restricting unsigned binary execution in user-writable directories and constraining arbitrary script/transfer utility invocation (`curl.exe`, `bitsadmin.exe`, `certutil.exe`) where not operationally required.

---

## 2. Telemetry & Detection Strategy

Focus endpoint collection on high-signal process creation telemetry (Sysmon Event ID 1 or equivalent EDR process-lineage events) capturing `Image`, `ParentImage`, `CommandLine`, `ParentCommandLine`, `ProcessGuid`, `ParentProcessGuid`, `User`, and `IntegrityLevel`:

- **Critical Triage (`Privilege Escalation`):** Alert immediately when a parent carrying `--type=renderer` spawns any non-browser executable (`BM-DET-003`), or when a non-updater child of `chrome.exe`/`msedge.exe` runs as `NT AUTHORITY\SYSTEM` or `High` integrity (`BM-DET-004`).
- **High Triage (`Execution`):** Alert when a browser spawns shells (`cmd.exe`, `powershell.exe`) or file-transfer utilities, elevating confidence when a `ProcessGuid`-linked child performs network retrieval within 120 seconds (`BM-DET-001`, `BM-DET-002`).
- **False-Positive Tuning:** Maintain narrow allowlists for signed vendor updaters (`GoogleUpdate.exe`, `MicrosoftEdgeUpdate.exe`) and documented Chrome Native Messaging host binaries by full path and code-signing certificate rather than broad executable-name exclusions.

---

## 3. Incident Containment & Response Priorities

If `BM-DET-003` or `BM-DET-004` triggers on a production Windows host:
1. **Network Isolation (`Immediate`):** Quarantine the host via EDR network containment before terminating processes so active volatile memory and C2 socket state are preserved while cutting off stage-two payload retrieval (e.g., modular backdoors reported by Proofpoint).
2. **Volatile Evidence Preservation:** Capture active process tree, loaded unsigned DLLs inside browser broker processes, active network connections, and browser history/cache artifacts under chain-of-custody SHA-256 hashing (`src/evidence.py`).
3. **Credential & Session Hygiene:** Because post-LPE `SYSTEM` execution defeats Site Isolation and grants access to local DPAPI-protected browser cookie/token stores and LSASS credentials, revoke active SSO session tokens and rotate user/local administrative credentials associated with the host.
4. **Rebuild & Patch:** Re-image confirmed kernel-compromised hosts to a verified patched baseline rather than attempting in-place cleanup after Ring 0 memory corruption.

---

## 4. Verifying Remediation Without Running an Exploit

Defenders must never run live browser or kernel exploits against production or staging fleets to test patching. Verify remediation safely using deterministic read-only checks:

1. **Browser Binary & Running-Version Verification:**
   - Run `python3 -m src.main audit` (or collect fleet inventory via `scripts/windows/collect_inventory.ps1` and pass `--windows-inventory`) to verify `chrome.exe` / `Google Chrome.app` reports `>= 153.0.8010.36`.
   - Confirm active running browser processes load the updated version directory (verifying no stale pre-restart browser instances remain open).
2. **Windows Kernel Patch & Reboot Verification:**
   - Confirm presence of the September 2026+ cumulative update KB (or verify `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\UBR` meets or exceeds the September 2026 MSRC build revision for that Windows release) **and** check OS last-boot timestamp postdates KB installation.
3. **Detection Pipeline Regression Testing:**
   - Run `python3 -m unittest discover -s tests -v` and replay `fixtures/synthetic_events.json` / `fixtures/synthetic_events.xml` through `python3 -m src.main analyze` to verify detection rules fire accurately without executing malicious binaries.
