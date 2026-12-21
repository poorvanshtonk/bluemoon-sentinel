# Patch & Provenance Analysis

This document details the verified source-level fixes for the two open-source V8 vulnerabilities (`CVE-2026-85046` and `CVE-2026-87491`), explains the "patch gap" dynamics observed in the September 2026 campaigns, and documents patch-verification constraints for the closed-source Windows kernel fix (`CVE-2026-85880`).

---

## 1. The Open-Source "Patch Gap" Timeline

```mermaid
flowchart LR
    T1["2026-08-07: V8 Commit e0562d87 (Fixes Issue 542403045 / CVE-2026-85046)"]
    T2["2026-08-11: V8 Commit 36079c36 (Fixes Issue 543557673 / CVE-2026-87491)"]
    T3["2026-08-28 to 2026-09-04: BlueMoon In-the-Wild Campaigns Observed (Proofpoint & Volexity)"]
    T4["2026-09-03: Chrome 152.0.7977.82/.83 Stable Ships (Fixes CVE-2026-85046)"]
    T5["2026-09-08: Chrome 153.0.8010.36 Stable & Microsoft Sept Patch Tuesday Ship (Fixes CVE-2026-87491 & CVE-2026-85880)"]

    T1 --> T2 --> T3 --> T4 --> T5
```

- **Key Observation (`High confidence`):** Both Chromium fixes—along with their regression tests (`regress-crbug-542403045.js` and `regress-543557673.js`)—were publicly visible in the upstream V8 Git repository for **3–4 weeks** before shipping in stable consumer builds, enabling threat actors monitoring Chromium commits to weaponize unpatched stable endpoints during the release gap.

---

## 2. Stage 1 Patch Analysis — `CVE-2026-85046`

- **Commit:** `e0562d87ad9c17042b581582c99237d798572e67` (`[compiler] Don't inline Array.prototype.sort on mixed elements kinds`)
- **Author / Date:** Jakob Linke (`2026-08-07T06:52:18Z`), Chromium Review `8213162`
- **Changed Files Verified:**
  1. `src/compiler/js-call-reducer.cc` (`+12 / -0`)
  2. `src/maglev/maglev-graph-builder.cc` (`+10 / -0`)
  3. `test/mjsunit/regress/regress-crbug-542403045.js` (`+89 / -0`)
- **Engineering Logic of the Fix:** Prior to the patch, both `TurboFan` (`JSCallReducer`) and `Maglev` reused polymorphic receiver-map checks designed for read-only array iteration, where unioning `{PACKED_SMI_ELEMENTS, PACKED_ELEMENTS}` into `PACKED_ELEMENTS` is safe. The fix checks that every map in the polymorphic feedback set shares an identical `elements_kind` before permitting `Array.prototype.sort` inlining. If element kinds differ across maps, compilation declines inlining and delegates to the generic runtime sort implementation, eliminating unsound post-comparator copy-backs (`High confidence`).

---

## 3. Stage 2 Patch Analysis — `CVE-2026-87491`

- **Commit:** `36079c36283aaf3d0cee0797e46ddc278988f7f2` (`[wasm][sandbox] Fix side effects of WasmGetOwnProperty builtin`)
- **Author / Date:** Jakob Kummerow (`2026-08-11T18:27:41Z`), Chromium Review `8234942`
- **Changed Files Verified:**
  1. `src/builtins/builtins-definitions.h` (`+1 / -0`)
  2. `src/builtins/builtins-wasm-gen.cc` (`+65 / -0`)
  3. `src/builtins/wasm.tq` (`+0 / -29`)
  4. `src/compiler/turboshaft/builtin-call-descriptors.h` (`+3 / -7`)
  5. `src/wasm/baseline/liftoff-compiler.cc` (`+2 / -6`)
  6. `src/wasm/turboshaft-graph-interface.cc` (`+7 / -11`)
  7. `test/mjsunit/sandbox/regress/regress-543557673.js` (`+125 / -0`)
- **Engineering Logic of the Fix:** Rather than weakening Turboshaft's optimization assumptions by marking `WasmGetOwnProperty` as arbitrary-JS-executing, the V8 team removed the Torque implementation that called `GetPropertyWithReceiver()` and replaced it with a dedicated CodeStubAssembler (`builtins-wasm-gen.cc`) fast path that reads own data properties directly without invoking JavaScript getters. This brings the runtime behavior strictly into compliance with the compiler's `no-side-effect` contract (`High confidence`).

---

## 4. Stage 3 Patch Verification — `CVE-2026-85880`

- **Vendor Release:** Microsoft September 2026 Security Updates (`2026-09-08`, MSRC `CVE-2026-85880`).
- **Source Availability Limitation:** No source code diff is publicly available for Windows kernel (`ntoskrnl.exe` / `RtlpCreateServerAcl`).
- **Safe Non-Exploiting Remediation Verification:**
  1. Query installed Windows cumulative update KBs (`Get-HotFix` / `scripts/windows/collect_inventory.ps1`) and OS Update Build Revision (`HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\UBR`).
  2. Confirm reboot completion so the updated kernel image (`ntoskrnl.exe`) is active in memory rather than pending restart.
  3. Cross-check installed KB or superseded rollup chain against MSRC's official build-to-KB table for `CVE-2026-85880`.
  4. For local V8 checkouts, run `python3 -m src.main audit --v8-repo /path/to/v8` to verify commit SHA and changed-file provenance for both `CVE-2026-85046` and `CVE-2026-87491` without compiling or running vulnerable binaries.
