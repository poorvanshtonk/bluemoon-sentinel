# Synthetic Telemetry & Inventory Fixtures

All files in `fixtures/` are **100% synthetic, non-weaponized test inputs** designed strictly for deterministic offline validation of BlueMoon Sentinel's parsers, detection heuristics, and patch-comparison rules.

> [!IMPORTANT]
> These fixtures do **not** come from a compromised host, contain **no** exploit payloads or live indicators, and must **never** be presented as proof of CVE exploitation. RFC 2606 reserved domains (`example.invalid`) and placeholder GUIDs are used throughout.

## Included Fixtures

| File | Format | Purpose |
| :--- | :--- | :--- |
| `synthetic_events.json` | JSON Array | Six Sysmon Event ID 1 records covering benign baseline activity (`explorer.exe -> notepad.exe`, normal `chrome.exe -> chrome.exe --type=renderer`, and legitimate `GoogleUpdate.exe` under `SYSTEM`) alongside three positive test cases (`--type=renderer` spawning `whoami.exe`, `chrome.exe` spawning elevated `cmd.exe`, and `ProcessGuid`-correlated `curl.exe`). |
| `synthetic_events.xml` | Windows Event XML | Two Sysmon Event ID 1 XML records validating `http://schemas.microsoft.com/win/2004/08/events/event` namespace parsing: one benign `msedge.exe --type=gpu-process` child and one suspicious `msedge.exe -> curl.exe` transfer invocation. |
| `synthetic_windows_inventory.json` | Inventory JSON | Synthetic offline Windows 11 Build `22000` inventory with Google Chrome `152.0.7977.60` and pre-September hotfix `KB5041585`, used to verify conservative patch-baseline logic (flagging Chrome below `152.0.7977.83` / `153.0.8010.36` while requiring explicit KB/UBR verification rather than assuming Windows kernel vulnerability from build `22000` alone). |
