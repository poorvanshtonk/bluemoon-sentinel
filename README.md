# BlueMoon Sentinel

**Browser-to-Windows Security Research & Defensive Detection Toolkit**

BlueMoon Sentinel is an offline-first, defensive research project and zero-dependency Python 3.11+ security toolkit investigating the late August–September 2026 **BlueMoon** exploit chain:

- **`CVE-2026-85046`** — Chromium V8 JIT (`Maglev`/`TurboFan`) inline `Array.prototype.sort` type confusion.
- **`CVE-2026-87491`** — Chromium V8 WebAssembly (`WasmGetOwnProperty`) side-effect mismatch & V8 Heap Sandbox escape.
- **`CVE-2026-85880`** — Microsoft Windows ALPC (`RtlpCreateServerAcl`) heap buffer overflow local privilege escalation.

---

## Key Research & Engineering Highlights

- **Primary-Source Grounded (`A/B/C/D` Evidence Framework):** Anchored directly to upstream V8 Git commits (`e0562d87ad9c17042b581582c99237d798572e67` and `36079c36283aaf3d0cee0797e46ddc278988f7f2`), official Google Chrome Desktop Stable advisories (`2026-09-03` & `2026-09-08`), MSRC `CVE-2026-85880`, CISA KEV records, and Proofpoint/Volexity campaign reporting. Start at [research/EXECUTIVE-SUMMARY.md](research/EXECUTIVE-SUMMARY.md) and the full submission dossier [reports/BlueMoon-Sentinel-Final-Research-Report.md](reports/BlueMoon-Sentinel-Final-Research-Report.md) ([PDF](reports/BlueMoon-Sentinel-Final-Research-Report.pdf)).
- **Three-CVE Chain Version Intersection (`src/patch_audit.py`):** Evaluates browser baselines and Windows cumulative update KBs jointly without inferring full-chain exposure from a single outdated component or guessing Windows kernel vulnerability from major OS build numbers (`19045`, `22000`) alone.
- **Transparent Sysmon Detection Engine (`src/telemetry.py`, `src/detection.py`):** Parses offline Sysmon Event ID 1 exports (`JSON`, `NDJSON`, and `XML` with 20 MiB size caps and full-buffer `DOCTYPE`/`ENTITY` blocking) against configurable rules (`BM-DET-001`..`004`) with null-GUID/host-scoped `ProcessGuid` correlation, false-positive guidance, blind spots, and investigation steps.
- **Chain-of-Custody Integrity & Redaction (`src/evidence.py`):** Hashes evaluated inputs with SHA-256 and scrubs user paths, `DOMAIN\User` tokens, emails, and `Bearer`/API secrets while preserving `cve_exploitation_proven: false` guardrails.

---

## Live Execution Previews (macOS M4 Pro — Offline & Read-Only)

### 1. Three-CVE Exposure Intersection & Post-Escape Detection Findings
![3-CVE Version Intersection and Behavioral Detection Findings](docs/assets/bluemoon-detection-findings.png)

### 2. Verified Upstream V8 Patch Evidence (`CVE-2026-85046` & `CVE-2026-87491`)
![Upstream V8 Compiler Patch Diff for CVE-2026-85046](docs/assets/cve-2026-85046-v8-patch-diff.png)

*(See [research/patch-analysis.md](research/patch-analysis.md) for the Stage 2 `WasmGetOwnProperty` sandbox diff.)*

### 3. Offline Sysmon JSON/XML CLI Detection & SHA-256 Verification
![Offline Sysmon JSON/XML Telemetry Detection and SHA-256 Verification](docs/assets/telemetry-detection-and-hashes.png)

### 4. Automated Regression Test Suite (`23 / 23` Passing)
![Pytest Automated Regression Test Suite](docs/assets/pytest-regression-suite.png)

*(See [docs/DEMO.md](docs/DEMO.md) for the full step-by-step walkthrough and 3-CVE patch-intersection audit output.)*

---

## Safety & Platform Validation Honesty

- **Strictly Defensive Scope:** Contains **zero** browser exploits, V8 sandbox-escape payloads, shellcode, kernel LPE exploits, process injectors, or malware.
- **Environment Honesty (MacBook Pro M4 Pro, macOS):**
  - *macOS-verified:* Local OS/Chrome `Info.plist` inspection, Python 3.11+ CLI pipeline, and 23 automated `unittest`/`pytest` tests.
  - *Synthetic fixture & static source validation:* Offline Windows inventory auditing, Sysmon JSON/XML detection, and V8 commit provenance analysis.
  - *Windows-only (unvalidated on live Windows):* Optional read-only PowerShell collectors (`scripts/windows/*.ps1`) and live Windows ALPC/AppContainer behavior require a disposable Windows lab VM.
  - *Unverified hypotheses (`D`):* Stage 1-to-Stage 2 landing-page heap coupling (`HYP-01`) and closed-source `ntoskrnl.exe` binary patch details (`HYP-03`) are explicitly labeled `UNVERIFIED`.

---

## Repository Navigation

| Directory / File | Contents |
| :--- | :--- |
| [research/EXECUTIVE-SUMMARY.md](research/EXECUTIVE-SUMMARY.md) | High-level research overview, `A/B/C/D` classification table, and validation summary |
| [research/CVE-2026-85046.md](research/CVE-2026-85046.md), [CVE-2026-87491.md](research/CVE-2026-87491.md), [CVE-2026-85880.md](research/CVE-2026-85880.md) | Standardized 10-section vulnerability analyses |
| [research/attack-chain-analysis.md](research/attack-chain-analysis.md) & [security-boundaries.md](research/security-boundaries.md) | Stage transitions, 3-CVE version intersection, Site Isolation, V8 Sandbox, Mojo & ALPC |
| [research/patch-analysis.md](research/patch-analysis.md) & [references.md](research/references.md) | 27–28 day patch-gap timeline, V8 commit diffs, and annotated primary reference register |
| [docs/architecture.md](docs/architecture.md), [methodology.md](docs/methodology.md), [mitigation.md](docs/mitigation.md), [limitations.md](docs/limitations.md) | Toolkit dataflow diagram, detection rule specifications, hardening, and limitations |
| [docs/DEMO.md](docs/DEMO.md) & [docs/qa-report.md](docs/qa-report.md) | Reproducible walkthrough with actual CLI outputs, SHA-256 checks, and QA audit |
| [reports/BlueMoon-Sentinel-Final-Research-Report.md](reports/BlueMoon-Sentinel-Final-Research-Report.md) ([.pdf](reports/BlueMoon-Sentinel-Final-Research-Report.pdf)) | Final 16-section technical submission report (Markdown & PDF) |
| `src/`, `config/`, `fixtures/`, `tests/` | Python 3.11+ Modules A–E, JSON configs, synthetic JSON/XML fixtures, and 23 regression tests |

---

## Quick Start

See [docs/DEMO.md](docs/DEMO.md) for full outputs and hash verification.

```bash
# 1. Run 23 unit & integration tests (zero external dependencies)
python3 -m unittest discover -s tests -v

# 2. Optional: run with pytest in an isolated virtual environment
python3 -m venv .venv && ./.venv/bin/pip install -r requirements.txt
./.venv/bin/pytest -v

# 3. Audit local host + offline Windows inventory (with 3-CVE version intersection)
python3 -m src.main audit --windows-inventory fixtures/synthetic_windows_inventory.json

# 4. Analyze synthetic Sysmon JSON & XML telemetry
python3 -m src.main analyze fixtures/synthetic_events.json fixtures/synthetic_events.xml

# 5. Run full assessment pipeline (JSON + Markdown reports + SHA-256 manifest)
python3 -m src.main run \
  --telemetry fixtures/synthetic_events.json fixtures/synthetic_events.xml \
  --windows-inventory fixtures/synthetic_windows_inventory.json \
  --json-out reports/automated-assessment.json \
  --md-out reports/automated-assessment.md \
  --manifest-out evidence/evidence_manifest.json
```

---

## Reference Attribution & GitHub Metadata

- **Reference Project:** `https://github.com/AmpedWasTaken/BlueMoon-Windows-Exploit-Chain` (audited locally at commit `919a14e45da7bac4fa7dc8bc9d0ffe8e5fcd9b55` under `reference/source/`; excluded from Git via `.gitignore`).
- **Repository Description:** Browser-to-Windows security research and defensive detection toolkit covering V8 vulnerabilities, sandbox boundaries, Windows ALPC and offline telemetry analysis.
- **Suggested Topics:** `cybersecurity`, `security-research`, `browser-security`, `v8`, `windows-security`, `threat-detection`, `sysmon`, `python`, `defensive-security`, `vulnerability-research`
