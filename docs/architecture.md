# BlueMoon Sentinel — System Architecture

**BlueMoon Sentinel** is a modular, zero-external-dependency Python 3.11+ defensive research and telemetry analysis toolkit designed for cross-platform offline analysis on macOS/Linux while cleanly isolating optional read-only Windows collectors.

---

## 1. Component Dataflow Diagram

```mermaid
flowchart TD
    subgraph Config["Configuration Layer (config/)"]
        PB["patch_baselines.json (Verified Chrome & MSRC Baselines)"]
        DR["detection_rules.json (Configurable Behavioral Rules)"]
    end

    subgraph Inputs["Read-Only Inputs"]
        HOST["Local OS & Chrome Bundle Metadata (macOS / Linux / Windows)"]
        WINV["Offline Windows Inventory JSON (Optional)"]
        V8GIT["Local V8 Git Checkout (Optional Commit Provenance)"]
        LOGS["Offline Sysmon Event ID 1 Fixtures (JSON / NDJSON / XML)"]
    end

    subgraph Modules["Core Python Modules (src/)"]
        MA["Module A: patch_audit.py"]
        MB["Module B: telemetry.py"]
        MC["Module C: detection.py"]
        MD["Module D: evidence.py (SHA-256 + PII Redaction)"]
        ME["Module E: report_generator.py"]
        CLI["CLI Orchestrator: main.py"]
    end

    subgraph Deliverables["Verified Outputs"]
        MAN["evidence/evidence_manifest.json"]
        JSONR["reports/automated-assessment.json"]
        MDR["reports/automated-assessment.md"]
    end

    PB --> MA
    HOST --> MA
    WINV --> MA
    V8GIT --> MA

    LOGS --> MB
    MB --> MC
    DR --> MC

    MA --> MD
    MC --> MD
    MD --> MAN
    MD --> ME
    ME --> JSONR
    ME --> MDR
    CLI --> MA
    CLI --> MB
    CLI --> MC
    CLI --> MD
    CLI --> ME
```

---

## 2. Module Responsibilities

| Module | File | Key Responsibilities |
| :--- | :--- | :--- |
| **Module A** | `src/patch_audit.py` | Detects local OS and browser versions, validates dotted version tuples, evaluates against verified vendor baselines, inspects offline Windows inventory files without overclaiming from OS build numbers, and verifies V8 Git commit provenance (`e0562d87` and `36079c36`). |
| **Module B** | `src/telemetry.py` | Safely parses offline Sysmon Event ID 1 logs in JSON array, NDJSON, and Windows Event XML formats (blocking XML `DOCTYPE`/`ENTITY` expansion and files >20 MiB) into normalized `ProcessEvent` objects and lineage summaries. |
| **Module C** | `src/detection.py` | Evaluates normalized events against `config/detection_rules.json`, performing forward-bounded `ProcessGuid` descendant correlation (`time_near`) and attaching severity, confidence, explanations, and false-positive notes. |
| **Module D** | `src/evidence.py` | Computes streaming SHA-256 digests, enforces epistemic classification (`A_PUBLIC_FACT` through `D_UNVERIFIED_HYPOTHESIS`), refuses missing files, and redacts personal paths, `DOMAIN\User` identifiers, emails, and tokens. |
| **Module E** | `src/report_generator.py` | Renders redacted JSON and Markdown security reports combining CVE baselines, environment/patch findings, telemetry lineage, detection alerts, and SHA-256 evidence tables. |
| **Module F** | `tests/test_*.py` | 22 deterministic unit and end-to-end CLI regression tests runnable via both `python3 -m unittest` and `pytest`. |

---

## 3. Platform Separation Matrix (macOS vs. Windows)

| Capability | macOS Host (Executed & Verified) | Windows Host (Separated / Unverified Live) |
| :--- | :--- | :--- |
| Local OS & Chrome `Info.plist` version audit | **Verified** (`src/patch_audit.py`) | Uses `platform.win32_ver()` / offline inventory JSON |
| Offline Windows KB & Chrome inventory evaluation | **Verified** via `fixtures/synthetic_windows_inventory.json` | Live export via `scripts/windows/collect_inventory.ps1` (**not run on macOS**) |
| Offline Sysmon JSON, NDJSON & XML analysis | **Verified** (`src/telemetry.py`, `src/detection.py`) | Live export via `scripts/windows/export_sysmon_events.ps1` (**not run on macOS**) |
| V8 Git commit provenance check (`git rev-parse`/`diff-tree`) | **Verified** via unit mocks & upstream GitHub API | Identical `git` subprocess behavior |
| Live Windows AppContainer / ALPC kernel validation | **Not applicable / never claimed** | Requires isolated Windows lab VM |
