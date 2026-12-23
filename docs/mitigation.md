# Detection Engineering, Mitigation & Non-Exploiting Verification Guide

This document specifies the four behavioral detection rules implemented in `config/detection_rules.json` and `src/detection.py`, explains Sysmon Event ID 1 visibility boundaries, and provides actionable hardening, incident-containment, and non-exploiting patch-verification procedures.

---

## 1. Behavioral Detection Rule Specifications (`BM-DET-001` – `BM-DET-004`)

> [!IMPORTANT]
> Process-creation rules detect **suspicious post-escape behaviors** (`Classification C — Technical inference`), not in-memory V8 or ALPC exploitation itself. Every alert emitted by `src/detection.py` explicitly sets `cve_exploitation_proven = False`.

![Triggered Post-Escape and Privilege-Escalation Alerts](assets/bluemoon-detection-findings.png)

### `BM-DET-001` — Browser Spawning Command Interpreter
- **Detection Objective:** Identify suspicious command-interpreter execution (`cmd.exe`, `powershell.exe`, `pwsh.exe`, `wscript.exe`, `cscript.exe`) directly parented by a Chromium-family browser, upgrading confidence when a `ProcessGuid`-linked descendant performs network retrieval within 120 seconds.
- **Required Telemetry:** Sysmon Event ID 1 (`Image`, `ParentImage`, `CommandLine`, `ProcessGuid`, `ParentProcessGuid`, `UtcTime`, `Computer`).
- **Logic:** Matches `ParentImage` basename in `{chrome.exe, msedge.exe, brave.exe}` and `Image` basename in configured shells. If `ProcessGuid` is non-zero, searches same-host (`Computer`) Event ID 1 records occurring `0 <= delta <= 120s` after parent creation where `ParentProcessGuid == ProcessGuid` and `CommandLine` contains HTTP/transfer indicators (`http://`, `https://`, `invoke-webrequest`, `start-bitstransfer`, `downloadfile(`).
- **Severity & Confidence:** `high` severity; `medium` base confidence (upgraded to `high` when direct or correlated descendant network indicators match).
- **False Positives:** Registered Chrome/Edge Native Messaging host scripts (e.g., enterprise password managers or hardware token helpers); automated Selenium/Playwright/WebDriver test runners.
- **Known Blind Spots:** Purely in-memory post-exploitation implants injected into existing browser processes that never spawn a shell executable; renamed shell binaries outside the configured list.
- **Recommended Investigation Steps:**
  1. Inspect `ParentCommandLine` to determine whether the parent is the main browser broker or an unexpected helper process.
  2. Audit `HKLM`/`HKCU` `NativeMessagingHosts` manifests to verify whether an authorized extension triggered the script.
  3. Pivot on the child and correlated descendant `ProcessGuid` across DNS/network and file-creation telemetry.

### `BM-DET-002` — Browser Direct Transfer Utility Invocation
- **Detection Objective:** Detect a Chromium browser directly spawning native OS command-line download tools carrying remote retrieval arguments.
- **Required Telemetry:** Sysmon Event ID 1 (`Image`, `ParentImage`, `CommandLine`, `ProcessGuid`, `UtcTime`).
- **Logic:** `ParentImage` in `{chrome.exe, msedge.exe, brave.exe}`, `Image` in `{curl.exe, bitsadmin.exe, certutil.exe}`, and `CommandLine` containing `http://`, `https://`, or `-urlcache`.
- **Severity & Confidence:** `high` severity; `medium` confidence.
- **False Positives:** Developer workstation custom URI protocol handlers delegating downloads to external CLI tools.
- **Known Blind Spots:** Stage-two payload retrieval performed over internal `WinHTTP`/`WinINet` sockets inside a compromised browser process; arguments obfuscated via response files (`curl -K file`).
- **Recommended Investigation Steps:**
  1. Extract destination URLs, target disk paths, and SHA-256 digests of any downloaded files.
  2. Review browser navigation history immediately preceding `UtcTime`.

### `BM-DET-003` — Sandboxed Renderer Spawning Non-Browser Process
- **Detection Objective:** Detect violations of Chromium's OS renderer sandbox boundary where a process carrying `--type=renderer` directly spawns any external non-browser executable.
- **Required Telemetry:** Sysmon Event ID 1 (`Image`, `ParentImage`, `ParentCommandLine`, `IntegrityLevel`, `User`, `ProcessGuid`).
- **Logic:** `ParentImage` in `{chrome.exe, msedge.exe, brave.exe}`, `ParentCommandLine` contains `--type=renderer`, and `Image` is not in `{chrome.exe, msedge.exe, brave.exe, crashpad_handler.exe}`.
- **Severity & Confidence:** `critical` severity; `high` confidence. Under Windows AppContainer, Untrusted Integrity Level, and Job-object restrictions, a sandboxed renderer cannot legitimately launch OS utilities (`whoami.exe`, `cmd.exe`, `rundll32.exe`).
- **False Positives:** Developer debugging sessions explicitly launched with `--no-sandbox`.
- **Known Blind Spots:** Telemetry pipelines that omit `ParentCommandLine`; exploit chains that migrate in-memory into the Medium-IL browser broker (`chrome.exe` without `--type=renderer`) before spawning children (which are caught instead by `BM-DET-001`/`004`).
- **Recommended Investigation Steps:**
  1. Verify `--no-sandbox` does **not** appear in `ParentCommandLine`.
  2. Check child `IntegrityLevel` (`Medium`, `High`, or `System` from a renderer parent confirms OS sandbox escape).
  3. Isolate host network connectivity immediately and preserve volatile browser process memory.

### `BM-DET-004` — Browser Child Executing at Elevated or SYSTEM Context
- **Detection Objective:** Identify non-updater child processes of standard user browsers executing under `NT AUTHORITY\SYSTEM` or `High`/`System` integrity following local privilege escalation.
- **Required Telemetry:** Sysmon Event ID 1 (`Image`, `ParentImage`, `User`, `IntegrityLevel`, `CommandLine`, `ProcessGuid`).
- **Logic:** `ParentImage` in `{chrome.exe, msedge.exe, brave.exe}`, `Image` not in `{googleupdate.exe, microsoftedgeupdate.exe, braveupdate.exe, elevation_service.exe}`, and (`IntegrityLevel` in `{high, system}` or `User == NT AUTHORITY\SYSTEM`).
- **Severity & Confidence:** `critical` severity; `high` confidence.
- **False Positives:** Browsers explicitly launched via *Run as Administrator*; third-party Chromium updater helpers not yet allowlisted.
- **Known Blind Spots:** In-memory kernel token elevation of an existing process that spawns zero child processes; filename-only updater exclusions (production EDR rules should enforce full path and Authenticode signature validation).
- **Recommended Investigation Steps:**
  1. Compare parent browser token integrity (`Medium`) against child integrity (`System`) to confirm an anomalous privilege transition.
  2. Verify binary path and Authenticode signature of the child image.
  3. Trigger immediate host containment, SSO/session revocation, and Windows September 2026 KB verification (`CVE-2026-85880`).

---

## 2. `ProcessGuid` Correlation Safeguards & Sysmon Event ID 1 Limitations

### `ProcessGuid` Correlation Correctness (`src/detection.py`)
- Unlike reusable OS numeric PIDs, Sysmon's `ProcessGuid` uniquely identifies a process instance on a host.
- `src/detection.py` enforces three safeguards before joining a descendant event:
  1. **Non-Zero GUID Validation (`is_meaningful_guid`):** Rejects empty strings and Sysmon fallback zero GUIDs (`{00000000-0000-0000-0000-000000000000}`) to prevent false joins across unrelated orphan records.
  2. **Host Scoping:** Requires matching `Computer` fields when populated so multi-host batch analysis never correlates processes across distinct endpoints.
  3. **Forward-Bounded Window (`time_near`):** Requires `0 <= (t_child - t_parent) <= correlation_window_seconds` (default `120s`), rejecting out-of-order or stale events.

### Why Complementary ETW / EDR Telemetry Is Necessary
Sysmon Event ID 1 provides **zero direct visibility** into Stages 1 and 2 (in-memory V8 JIT type confusion and WebAssembly sandbox escape) and only detects Stage 3 (`CVE-2026-85880`) **if** the post-escalation payload spawns a child process. Detecting purely fileless, in-memory broker injection requires:
- Kernel Event Tracing for Windows (`Microsoft-Windows-Kernel-Audit-API-Calls` / `OpenProcess` handle requests from low-integrity renderers).
- EDR user-mode memory telemetry (unbacked RWX/RX executable pages outside signed DLL modules or unexpected ALPC port creation patterns).

---

## 3. Preventive Mitigations & Containment Priorities

1. **Close the Patch Gap (`High Priority`):** Enforce automated updates and mandatory browser relaunch policies to **Google Chrome `>= 153.0.8010.37` on Windows/macOS (`>= 153.0.8010.36` on Linux)** (remediating both `CVE-2026-85046` and `CVE-2026-87491`) and deploy **Microsoft September 2026+ Cumulative Updates** with verified system reboots (`CVE-2026-85880`).
2. **JIT & WebAssembly Attack-Surface Reduction:** Apply Chrome Enterprise policy `JavaScriptJitAllowed = false` (or block JIT on untrusted external origins) for high-risk user groups, disabling `Maglev`, `TurboFan`, and `Turboshaft` optimization attack surfaces.
3. **Preserve Sandbox Policies & WDAC:** Ban `--no-sandbox` via enterprise group policy and restrict unsigned binaries and unneeded CLI downloaders (`curl.exe`, `bitsadmin.exe`, `certutil.exe`) via WDAC/AppLocker.
4. **Incident Containment:** Upon confirmed `BM-DET-003` or `BM-DET-004` triage, network-isolate the endpoint via EDR prior to killing processes, preserve volatile memory and SHA-256 artifacts, revoke all browser-cached SSO sessions/DPAPI secrets, and re-image kernel-compromised hosts.

---

## 4. Verifying Remediation Without Running an Exploit

1. Run `python3 -m src.main audit` (or inspect exported Windows inventories from `scripts/windows/collect_inventory.ps1`) to verify browser binaries meet the platform-specific target (`>= 153.0.8010.37` on Windows/macOS, `>= 153.0.8010.36` on Linux) and running processes match the updated version directory.
2. Confirm September 2026+ Windows cumulative update installation via `Get-HotFix` and `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\UBR` against MSRC `CVE-2026-85880` build tables, verifying OS last-boot time postdates patch installation.
3. Replay synthetic fixtures (`python3 -m src.main analyze fixtures/synthetic_events.json fixtures/synthetic_events.xml`) to verify SIEM/detection rule health safely offline.
