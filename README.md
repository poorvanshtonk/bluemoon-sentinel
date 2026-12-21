# BlueMoon Sentinel

**Browser-to-Windows Security Research & Defensive Detection Toolkit**

BlueMoon Sentinel is a defensive research repository and zero-dependency Python 3.11+ security analysis toolkit investigating the publicly reported **BlueMoon** exploit chain (`CVE-2026-85046`, `CVE-2026-87491`, and `CVE-2026-85880`).

---

## Scope & Safety Boundaries

- **Authorized Defensive Research Only:** Contains **no** browser exploits, V8 sandbox-escape payloads, Windows ALPC kernel exploits, shellcode, process injectors, or malware samples.
- **Read-Only & Offline Operation:** Performs read-only OS/browser version checks, upstream V8 Git commit provenance verification, and offline analysis of synthetic Sysmon Event ID 1 telemetry (`JSON`, `NDJSON`, and `XML`).
- **Epistemic Integrity:** Explicitly separates **(A)** publicly documented facts, **(B)** independently reproduced offline observations, **(C)** technical interpretations, and **(D)** unverified hypotheses.
- **Platform Separation:** Developed and verified offline on **macOS** (`Python 3.11+`). Optional read-only Windows PowerShell collectors (`scripts/windows/*.ps1`) are separated and are **not** claimed as verified on a live Windows kernel without Windows VM execution.

---

## Repository Structure

```text
bluemoon-sentinel/
├── research/
│   ├── CVE-2026-85046.md          # Stage 1: V8 Array.prototype.sort type confusion
│   ├── CVE-2026-87491.md          # Stage 2: V8 WasmGetOwnProperty sandbox escape
│   ├── CVE-2026-85880.md          # Stage 3: Windows ALPC heap buffer overflow LPE
│   ├── attack-chain-analysis.md   # Inter-stage preconditions & Mermaid chain diagram
│   ├── security-boundaries.md     # Site Isolation, V8 Sandbox, Mojo Broker & ALPC
│   ├── patch-analysis.md          # Patch-gap timeline & upstream commit diff analysis
│   └── references.md              # Verified source register & evidence-confidence matrix
├── src/
│   ├── main.py                    # CLI orchestrator (audit, analyze, run)
│   ├── patch_audit.py             # Module A: Environment, baseline & V8 commit auditor
│   ├── telemetry.py               # Module B: Sysmon JSON/NDJSON/XML parser & lineage
│   ├── detection.py               # Module C: Configurable behavioral detection engine
│   ├── evidence.py                # Module D: SHA-256 provenance & PII redaction
│   └── report_generator.py        # Module E: JSON & Markdown report generator
├── config/
│   ├── detection_rules.json       # Transparent behavioral rules (BM-DET-001..004)
│   └── patch_baselines.json       # Verified Chrome 152/153 & MSRC Sept 2026 baselines
├── fixtures/
│   ├── synthetic_events.json      # Benign + suspicious Sysmon Event ID 1 JSON fixture
│   ├── synthetic_events.xml       # Sysmon Event ID 1 Windows Event XML fixture
│   ├── synthetic_windows_inventory.json
│   └── README.md
├── scripts/windows/               # Optional Windows-only read-only PowerShell collectors
├── tests/                         # Module F: 22 unittest + pytest regression tests
├── docs/
│   ├── architecture.md            # System architecture & macOS/Windows separation
│   ├── methodology.md             # Safe reproduction & epistemic framework
│   ├── mitigation.md              # Containment, hardening & non-exploiting verification
│   ├── limitations.md             # Platform boundaries & unverified hypotheses
│   └── qa-report.md               # Test results, defect log & compliance checklist
├── evidence/
│   ├── README.md
│   └── evidence_manifest.json     # Verified SHA-256 manifest of evaluated artifacts
├── reports/
│   ├── sample-report.md           # Full 17-section technical research report
│   ├── automated-assessment.md    # Reproducible CLI Markdown assessment output
│   └── automated-assessment.json  # Reproducible CLI JSON assessment output
├── AGENTS.md
├── pyproject.toml
├── requirements.txt
└── .gitignore
```

---

## Quick Start (macOS / Linux / Windows Python 3.11+)

### 1. Run Automated Regression Tests

Standard library `unittest` requires zero external packages:

```sh
python3 -m unittest discover -s tests -v
```

Or run with `pytest` inside an isolated virtual environment:

```sh
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/pytest -v
```

### 2. Audit Local OS, Browser & Offline Windows Inventory

```sh
python3 -m src.main audit --windows-inventory fixtures/synthetic_windows_inventory.json
```

### 3. Analyze Offline Sysmon JSON & XML Telemetry

```sh
python3 -m src.main analyze fixtures/synthetic_events.json fixtures/synthetic_events.xml
```

### 4. Execute Full Assessment & Generate Redacted Reports + SHA-256 Manifest

```sh
python3 -m src.main run \
  --telemetry fixtures/synthetic_events.json fixtures/synthetic_events.xml \
  --windows-inventory fixtures/synthetic_windows_inventory.json \
  --json-out reports/automated-assessment.json \
  --md-out reports/automated-assessment.md \
  --manifest-out evidence/evidence_manifest.json
```

---

## Reference Attribution

- **Research Reference Repository:** `https://github.com/AmpedWasTaken/BlueMoon-Windows-Exploit-Chain` (inspected at commit `919a14e45da7bac4fa7dc8bc9d0ffe8e5fcd9b55`, committed `2026-10-13T11:01:16+02:00`). Kept locally under `reference/source/` for research attribution and excluded from Git commits via `.gitignore`.
- **Primary Threat Intelligence:** Proofpoint (*Once in a BlueMoon*, 2026-09-09) and Volexity (*Mind the (Patch) Gap*, 2026-09-09).
- **Vendor Advisories & Upstream Fixes:** V8 commits `e0562d87ad9c17042b581582c99237d798572e67` and `36079c36283aaf3d0cee0797e46ddc278988f7f2`; Microsoft MSRC `CVE-2026-85880`.
