# Patch & Provenance Analysis

This document details the directly verified upstream V8 fixes for `CVE-2026-85046` and `CVE-2026-87491` (`Classification A`), analyzes the August–September 2026 open-source "patch gap," and documents non-exploiting patch verification rules for the closed-source Windows kernel update (`CVE-2026-85880`).

---

## 1. The Open-Source "Patch Gap" Timeline (`Classification A / B`)

```mermaid
flowchart LR
    T1["2026-08-04 & 08-06: Bugs 542403045 & 543557673 Reported to Chromium"]
    T2["2026-08-07: V8 Commit e0562d87 Publicly Landed (Fixes CVE-2026-85046)"]
    T3["2026-08-11: V8 Commit 36079c36 Publicly Landed (Fixes CVE-2026-87491)"]
    T4["2026-08-28 to 09-04: BlueMoon Multi-Actor Campaigns Observed (Proofpoint & Volexity)"]
    T5["2026-09-03: Chrome 152.0.7977.82/.83 Stable Ships (Fixes CVE-2026-85046)"]
    T6["2026-09-08: Chrome 153.0.8010.36/.37 & Microsoft Sept Patch Tuesday Ship (Fixes CVE-2026-87491 & CVE-2026-85880)"]

    T1 --> T2 --> T3 --> T4 --> T5 --> T6
```

- **Key Finding (`Classification A`, `High confidence`):** Both V8 fixes—and their accompanying regression tests (`regress-crbug-542403045.js` and `test/mjsunit/sandbox/regress/regress-543557673.js`)—were publicly readable in the upstream V8 Git repository for **27 to 28 days** before reaching stable end-user browsers, creating the patch-gap window exploited by BlueMoon operators.

---

## 2. Stage 1 Patch Analysis — `CVE-2026-85046` (`Classification A`)

- **Upstream Commit:** `e0562d87ad9c17042b581582c99237d798572e67` (`[compiler] Don't inline Array.prototype.sort on mixed elements kinds`)
- **Author & Timestamp:** Jakob Linke (`2026-08-07T06:52:18Z`), Chromium Issue `542403045`, Gerrit Review `8213162`
- **Desktop Stable Release (`2026-09-03`):** `152.0.7977.82/.83` (Windows & macOS) and `152.0.7977.82` (Linux)
- **Changed Files Verified:**
  1. `src/compiler/js-call-reducer.cc` (`+12 / -0`)
  2. `src/maglev/maglev-graph-builder.cc` (`+10 / -0`)
  3. `test/mjsunit/regress/regress-crbug-542403045.js` (`+89 / -0`)
- **Code-Level Fix Mechanics:** `TurboFan` (`JSCallReducer`) and `Maglev` previously permitted inlining `Array.prototype.sort` on polymorphic receiver maps by unioning their `elements_kind` values. The patch enforces that every map in the polymorphic feedback set shares an identical `elements_kind` prior to inlining; mixed-kind call sites fall back safely to the generic runtime sort builtin.

![Stage 1 Upstream V8 Patch Diff — Commit e0562d87](../docs/assets/cve-2026-85046-v8-patch-diff.png)

---

## 3. Stage 2 Patch Analysis — `CVE-2026-87491` (`Classification A`)

- **Upstream Commit:** `36079c36283aaf3d0cee0797e46ddc278988f7f2` (`[wasm][sandbox] Fix side effects of WasmGetOwnProperty builtin`)
- **Author & Timestamp:** Jakob Kummerow (`2026-08-11T18:27:41Z`), Chromium Issue `543557673`, Gerrit Review `8234942`
- **Desktop Stable Release (`2026-09-08`):** `153.0.8010.36/.37` (Windows & macOS) and `153.0.8010.36` (Linux)
- **Changed Files Verified:**
  1. `src/builtins/builtins-definitions.h` (`+1 / -0`)
  2. `src/builtins/builtins-wasm-gen.cc` (`+65 / -0`)
  3. `src/builtins/wasm.tq` (`+0 / -29`)
  4. `src/compiler/turboshaft/builtin-call-descriptors.h` (`+3 / -7`)
  5. `src/wasm/baseline/liftoff-compiler.cc` (`+2 / -6`)
  6. `src/wasm/turboshaft-graph-interface.cc` (`+7 / -11`)
  7. `test/mjsunit/sandbox/regress/regress-543557673.js` (`+125 / -0`)
- **Code-Level Fix Mechanics:** Deletes the Torque `WasmGetOwnProperty` implementation that called `GetPropertyWithReceiver()` and replaces it with a dedicated CodeStubAssembler (`builtins-wasm-gen.cc`) property lookup that reads own data properties without ever invoking JavaScript getters, restoring consistency with `Turboshaft`'s side-effect-free call descriptor.

![Stage 2 Upstream V8 Sandbox Patch Diff — Commit 36079c36](../docs/assets/cve-2026-87491-v8-sandbox-diff.png)

---

## 4. Stage 3 Patch Verification & Intersection Policy — `CVE-2026-85880`

- **Vendor Release (`Classification A`):** Microsoft September 2026 Patch Tuesday cumulative updates (`2026-09-08`, MSRC `CVE-2026-85880`).
- **Closed-Source Constraint (`Classification D — UNVERIFIED`):** Microsoft does not publish source diffs for `ntoskrnl.exe` (`RtlpCreateServerAcl`); binary diffing was not conducted on macOS (`HYP-03`).
- **Non-Exploiting Verification Rules (`src/patch_audit.py`):**
  1. **Platform-Aware Fixed Browser Baselines:** Verify Chrome `>= 152.0.7977.82` on Linux and `>= 152.0.7977.83` on Windows/macOS for `CVE-2026-85046`, and `>= 153.0.8010.36` on Linux vs. `>= 153.0.8010.37` on Windows/macOS for `CVE-2026-87491` (preventing a Windows/macOS host on the `.82` or `.36` split-rollout floor from being marked patched based on the Linux baseline).
  2. **Windows KB / UBR Verification:** Verify installed September 2026+ cumulative update KBs (`Get-HotFix` / `scripts/windows/collect_inventory.ps1`) or OS Update Build Revision (`UBR`) against MSRC build tables, and verify a system reboot occurred post-installation. Never classify a host vulnerable from base build numbers (`19045`, `22000`) alone.
  3. **Local V8 Git Provenance:** Run `python3 -m src.main audit --v8-repo /path/to/v8` to verify commit SHAs and changed file lists via read-only `git rev-parse` and `git diff-tree`.
