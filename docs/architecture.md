# BlueMoon Sentinel — Defensive Toolkit Architecture

**BlueMoon Sentinel** is an offline-first, zero-runtime-dependency Python 3.11+ defensive research and telemetry analysis toolkit. Every module is designed for deterministic execution on macOS/Linux while cleanly isolating optional read-only Windows PowerShell collectors.

---

## 1. End-to-End Architecture & Dataflow Diagram

```mermaid
flowchart TD
    subgraph ResearchInputs["Research & Baseline Inputs"]
        PB["config/patch_baselines.json (Verified Chrome & MSRC Baselines)"]
        DR["config/detection_rules.json (Configurable Rules BM-DET-001..004)"]
        HOST["Local Host OS & Chrome Bundle Metadata (Read-Only)"]
        WINV["fixtures/synthetic_windows_inventory.json (Offline Windows Inventory)"]
        V8GIT["Local V8 Git Checkout (Optional Commit Provenance)"]
    end

    subgraph TelemetryFixtures["Offline Telemetry Fixtures"]
        FJSON["fixtures/synthetic_events.json (JSON / NDJSON Event ID 1)"]
        FXML["fixtures/synthetic_events.xml (Sysmon Windows Event XML)"]
    end

    subgraph CoreToolkit["BlueMoon Sentinel Core (src/)"]
        CLI["src/main.py (CLI Orchestrator: audit | analyze | run)"]
        PA["src/patch_audit.py (Patch Audit & 3-CVE Version Intersection)"]
        TP["src/telemetry.py (Telemetry Parser & Lineage Summarizer)"]
        DE["src/detection.py (Detection Engine & ProcessGuid Correlator)"]
        EM["src/evidence.py (Evidence Manager: SHA-256 & PII Redaction)"]
        RG["src/report_generator.py (Report Generator)"]
    end

    subgraph Outputs["Verified Outputs"]
        MAN["evidence/evidence_manifest.json (SHA-256 Chain-of-Custody)"]
        JOUT["reports/automated-assessment.json (Structured JSON Output)"]
        MOUT["reports/automated-assessment.md (Analyst Markdown Output)"]
    end

    CLI --> PA
    CLI --> TP
    CLI --> DE
    CLI --> EM
    CLI --> RG

    PB --> PA
    HOST --> PA
    WINV --> PA
    V8GIT --> PA

    FJSON --> TP
    FXML --> TP
    TP -->|"Normalized ProcessEvent list"| DE
    DR --> DE

    PB --> EM
    DR --> EM
    WINV --> EM
    FJSON --> EM
    FXML --> EM
    EM --> MAN

    PA -->|"EnvironmentAuditResult"| RG
    TP -->|"TelemetrySummary list"| RG
    DE -->|"DetectionFinding list"| RG
    EM -->|"Redacted EvidenceStore"| RG
    RG --> JOUT
    RG --> MOUT
```

---

## 2. Data Flow & Component Responsibilities

1. **CLI Orchestrator (`src/main.py`):** Exposes `audit`, `analyze`, and `run` subcommands, catches expected I/O, schema, and subprocess exceptions cleanly (returning exit code `2` on validation errors), and coordinates data handoff without global state.
2. **Patch Audit (`src/patch_audit.py`):**
   - Enforces a 5 MiB configuration size cap (`MAX_CONFIG_BYTES`), parses numeric dotted versions (`parse_version_tuple`), and compares observed releases against `config/patch_baselines.json`.
   - Evaluates **Three-CVE Chain Version Intersection** (`evaluate_chain_intersection`) per target scope so satisfying a single outdated version condition never implies full browser-to-SYSTEM chain vulnerability.
   - Performs optional read-only V8 Git object verification (`verify_v8_commit_provenance` via `git rev-parse` and `git diff-tree`) for commits `e0562d87...` and `36079c36...`.
3. **Telemetry Parser (`src/telemetry.py`):**
   - Enforces a 20 MiB input cap (`MAX_TELEMETRY_BYTES`) and blocks XML `<!DOCTYPE` and `<!ENTITY` declarations across the entire buffer before invoking `xml.etree.ElementTree.fromstring`.
   - Normalizes JSON arrays, NDJSON streams, and Sysmon Event ID 1 XML exports into `ProcessEvent` dataclasses with cross-platform Windows/POSIX executable basename extraction (`windows_basename`).
4. **Detection Engine (`src/detection.py`):**
   - Validates `config/detection_rules.json` (including `1 <= correlation_window_seconds <= 86400` and severity/confidence enums).
   - Evaluates parent/child lineage, `--type=renderer` command-line constraints, integrity levels, and forward-bounded `ProcessGuid` → `ParentProcessGuid` joins while rejecting null/zero GUIDs (`{00000000-...}`) and cross-host (`Computer`) joins.
   - Attaches rule objective, explanations, false positives, known blind spots, investigation steps, and `cve_exploitation_proven: False`.
5. **Evidence Manager (`src/evidence.py`):**
   - Computes streaming 64 KiB-chunked SHA-256 digests (`compute_sha256`), normalizes standardized evidence classifications (`A`, `B`, `C`, `D`), refuses missing files (`FileNotFoundError`), and recursively redacts user home directories, `DOMAIN\User` tokens, emails, `Bearer` headers, and secret key-value pairs (`redact_data`).
6. **Report Generator (`src/report_generator.py`):**
   - Combines baseline metadata, per-CVE and three-CVE intersection verdicts, telemetry lineage summaries, detection alerts, and SHA-256 manifests into redacted JSON and Markdown reports.

---

## 3. Environment & Platform Validation Matrix

Primary development and verification environment: **MacBook Pro (M4 Pro), macOS (`Darwin 27.2.1`, `arm64`), Python 3.15.2**.

| Capability | Validation Status | Execution Scope |
| :--- | :--- | :--- |
| Local macOS OS & Chrome `Info.plist` audit | **macOS-verified** | Executed live on M4 Pro host (`Chrome 144.0.7559.97`) |
| Offline Windows KB & Chrome inventory audit + 3-CVE intersection | **Synthetic fixture validation** | Verified via `fixtures/synthetic_windows_inventory.json` & 23 unit tests |
| Offline Sysmon JSON, NDJSON & XML parsing + `BM-DET-001..004` | **Synthetic fixture validation** | Verified via `fixtures/synthetic_events.json` & `.xml` |
| Upstream V8 commit provenance (`e0562d87` & `36079c36`) | **Static source analysis** | Verified against official `v8/v8` Git commit metadata & mocked unit tests |
| `scripts/windows/collect_inventory.ps1` & `export_sysmon_events.ps1` | **Windows-only (not yet validated on Windows)** | Separated read-only PowerShell scripts; never claimed as macOS-tested |
| Live Windows ALPC kernel (`ntoskrnl.exe`) & AppContainer behavior | **Unverified on macOS** | Requires isolated disposable Windows lab VM |
