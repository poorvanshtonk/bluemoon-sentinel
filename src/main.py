"""BlueMoon Sentinel CLI Orchestrator.

Commands:
  audit   — Read-only local OS/browser and optional offline Windows/V8 patch audit.
  analyze — Offline Sysmon JSON/NDJSON/XML telemetry lineage and detection run.
  run     — Complete assessment pipeline generating JSON/Markdown reports and SHA-256 manifest.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

if __package__ is None or __package__ == "":
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.detection import evaluate_detections, load_detection_rules
from src.evidence import EvidenceStore, redact_data
from src.patch_audit import load_patch_baselines, run_environment_audit
from src.report_generator import build_report_payload, write_reports
from src.telemetry import format_investigation_table, load_telemetry_file, summarize_telemetry

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_BASELINES = REPO_ROOT / "config" / "patch_baselines.json"
DEFAULT_RULES = REPO_ROOT / "config" / "detection_rules.json"


def cmd_audit(args: argparse.Namespace) -> int:
    result = run_environment_audit(
        baselines_path=args.baselines,
        windows_inventory_path=args.windows_inventory,
        v8_repo_path=args.v8_repo,
    )
    output = json.dumps(redact_data(result.to_dict()), indent=2) + "\n"
    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(output, encoding="utf-8")
    print(output, end="")
    return 0


def cmd_analyze(args: argparse.Namespace) -> int:
    rules_cfg = load_detection_rules(args.rules)
    all_events = []
    summaries = []
    for t_path in args.telemetry:
        events = load_telemetry_file(t_path)
        all_events.extend(events)
        summary = summarize_telemetry(events, source_path=str(t_path))
        summaries.append(summary)
        print(format_investigation_table(summary))
        print()

    findings = evaluate_detections(all_events, rules_cfg)
    print(f"Detections triggered: {len(findings)}")
    for f in findings:
        print(f"  - [{f.severity.upper()} / {f.confidence}] {f.rule_id} ({f.rule_name}) @ {f.timestamp_utc}")

    if args.output:
        payload = redact_data(
            {
                "summaries": [s.to_dict() for s in summaries],
                "findings": [f.to_dict() for f in findings],
            }
        )
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return 0


def cmd_run(args: argparse.Namespace) -> int:
    baselines = load_patch_baselines(args.baselines)
    rules_cfg = load_detection_rules(args.rules)
    audit_res = run_environment_audit(
        baselines_path=args.baselines,
        windows_inventory_path=args.windows_inventory,
        v8_repo_path=args.v8_repo,
    )

    store = EvidenceStore()
    store.register_file(
        args.baselines,
        origin="verified_vendor_patch_baseline_config",
        epistemic_category="A_PUBLIC_FACT",
        notes="Configured Chromium and MSRC patch baselines",
        base_dir=REPO_ROOT,
    )
    store.register_file(
        args.rules,
        origin="defensive_behavioral_rule_config",
        epistemic_category="C_TECHNICAL_INTERPRETATION",
        notes="Configurable Sysmon Event ID 1 behavioral detection rules",
        base_dir=REPO_ROOT,
    )
    if args.windows_inventory:
        store.register_file(
            args.windows_inventory,
            origin="offline_windows_inventory_fixture",
            epistemic_category="B_REPRODUCED_OBSERVATION",
            notes="Offline Windows build and browser inventory input",
            base_dir=REPO_ROOT,
        )

    all_events = []
    summaries = []
    for t_path in args.telemetry:
        events = load_telemetry_file(t_path)
        all_events.extend(events)
        rel_name = Path(t_path).name
        summaries.append(summarize_telemetry(events, source_path=rel_name))
        store.register_file(
            t_path,
            origin="synthetic_sysmon_telemetry_fixture",
            epistemic_category="B_REPRODUCED_OBSERVATION",
            notes=f"Parsed {len(events)} offline event records",
            base_dir=REPO_ROOT,
        )

    findings = evaluate_detections(all_events, rules_cfg)
    report_payload = build_report_payload(
        audit_result=audit_res,
        telemetry_summaries=summaries,
        findings=findings,
        evidence_store=store,
        patch_baselines=baselines,
    )
    written = write_reports(
        report_payload,
        json_output_path=args.json_out,
        markdown_output_path=args.md_out,
    )
    if args.manifest_out:
        store.save_manifest(args.manifest_out)
        written["manifest"] = str(args.manifest_out)

    print(json.dumps({"status": "completed", "findings_count": len(findings), "outputs": written}, indent=2))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="bluemoon-sentinel",
        description="BlueMoon Sentinel — Browser-to-Windows Security Research & Detection Toolkit",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_audit = sub.add_parser("audit", help="Run read-only OS, browser, and baseline patch audit")
    p_audit.add_argument("--baselines", default=str(DEFAULT_BASELINES), help="Path to patch_baselines.json")
    p_audit.add_argument("--windows-inventory", help="Optional offline Windows build-inventory JSON")
    p_audit.add_argument("--v8-repo", help="Optional path to local V8 Git checkout for commit verification")
    p_audit.add_argument("--output", help="Optional JSON output path")
    p_audit.set_defaults(func=cmd_audit)

    p_analyze = sub.add_parser("analyze", help="Analyze offline Sysmon JSON/NDJSON/XML telemetry")
    p_analyze.add_argument("telemetry", nargs="+", help="One or more JSON, NDJSON, or XML telemetry files")
    p_analyze.add_argument("--rules", default=str(DEFAULT_RULES), help="Path to detection_rules.json")
    p_analyze.add_argument("--output", help="Optional JSON output path")
    p_analyze.set_defaults(func=cmd_analyze)

    p_run = sub.add_parser("run", help="Run full defensive audit, detection, evidence, and report pipeline")
    p_run.add_argument("--telemetry", nargs="+", required=True, help="Telemetry fixture paths (JSON/NDJSON/XML)")
    p_run.add_argument("--baselines", default=str(DEFAULT_BASELINES), help="Path to patch_baselines.json")
    p_run.add_argument("--rules", default=str(DEFAULT_RULES), help="Path to detection_rules.json")
    p_run.add_argument("--windows-inventory", help="Optional offline Windows build-inventory JSON")
    p_run.add_argument("--v8-repo", help="Optional local V8 Git repository checkout")
    p_run.add_argument("--json-out", help="Path to write JSON security report")
    p_run.add_argument("--md-out", help="Path to write Markdown security report")
    p_run.add_argument("--manifest-out", help="Path to write SHA-256 evidence manifest JSON")
    p_run.set_defaults(func=cmd_run)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except (OSError, ValueError, RuntimeError, json.JSONDecodeError) as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
