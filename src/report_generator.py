"""Module E — Report Generator.

Produces redacted JSON and Markdown security assessment reports combining
vulnerability baseline context, environment/patch audits, three-CVE version
intersection summaries, telemetry lineage, detection findings, and SHA-256
evidence manifests.
"""
from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Any

from src.detection import DetectionFinding
from src.evidence import EvidenceStore, redact_data
from src.patch_audit import EnvironmentAuditResult
from src.telemetry import TelemetrySummary


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def build_report_payload(
    audit_result: EnvironmentAuditResult,
    telemetry_summaries: list[TelemetrySummary],
    findings: list[DetectionFinding],
    evidence_store: EvidenceStore,
    patch_baselines: dict[str, Any],
) -> dict[str, Any]:
    """Assemble and redact the complete structured assessment report dictionary."""
    vulns_summary: list[dict[str, Any]] = []
    for cve_id, meta in patch_baselines.get("vulnerabilities", {}).items():
        vulns_summary.append(
            {
                "cve_id": cve_id,
                "title": meta.get("title", ""),
                "product": meta.get("product", ""),
                "category": meta.get("category", ""),
                "severity_rating": meta.get("severity_rating", ""),
                "advisory_date": meta.get("advisory_date", ""),
                "confidence": meta.get("confidence", "High confidence"),
                "advisory_url": meta.get("advisory_url", meta.get("source_url", "")),
                "source_url": meta.get("source_url", ""),
            }
        )

    sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for f in findings:
        if f.severity in sev_counts:
            sev_counts[f.severity] += 1

    payload = {
        "schema": "bluemoon-sentinel-security-report-v1",
        "generated_utc": utc_now_iso(),
        "toolkit": "BlueMoon Sentinel — Browser-to-Windows Security Research & Detection Toolkit",
        "epistemic_notice": (
            "Classifications: (A) Directly verified evidence, (B) Independently corroborated evidence, "
            "(C) Technical inference, (D) Unverified hypothesis. "
            "Synthetic or behavioral telemetry detections indicate suspicious process lineage only and "
            "never prove in-memory CVE exploitation."
        ),
        "vulnerability_baselines": vulns_summary,
        "patch_audit": audit_result.to_dict(),
        "telemetry_overview": [s.to_dict() for s in telemetry_summaries],
        "detection_summary": {
            "total_findings": len(findings),
            "by_severity": sev_counts,
            "findings": [f.to_dict() for f in findings],
        },
        "evidence_manifest": evidence_store.to_dict(),
    }
    return redact_data(payload)


def render_markdown_report(report_data: dict[str, Any]) -> str:
    """Render a structured Markdown security investigation summary from report_data."""
    lines: list[str] = [
        "# BlueMoon Sentinel — Automated Security & Telemetry Assessment Report",
        "",
        f"- **Generated (UTC):** `{report_data['generated_utc']}`",
        f"- **Schema:** `{report_data['schema']}`",
        f"- **Live Windows Kernel Execution:** `{report_data['patch_audit']['windows_validation_executed_live']}`",
        "",
        f"> **Epistemic Guardrail:** {report_data['epistemic_notice']}",
        "",
        "---",
        "",
        "## 1. Vulnerability Assessment Baselines (Classification A — Directly Verified Vendor Evidence)",
        "",
        "| CVE | Affected Component | High-Level Category | Severity | Advisory Date | Primary Reference |",
        "| :--- | :--- | :--- | :--- | :--- | :--- |",
    ]
    for v in report_data.get("vulnerability_baselines", []):
        lines.append(
            f"| `{v['cve_id']}` | {v['product']} | {v['category']} | {v['severity_rating']} | "
            f"`{v['advisory_date']}` | {v['source_url']} |"
        )

    host_os = report_data["patch_audit"].get("host_os", {})
    lines.extend(
        [
            "",
            "## 2. Environment & Patch Validation Summary (Classification B — Read-Only Audit)",
            "",
            f"- **Local Host OS:** `{host_os.get('system', 'unknown')}` "
            f"(release `{host_os.get('macos_version') or host_os.get('release', 'unknown')}`, "
            f"arch `{host_os.get('machine', 'unknown')}`, source `{host_os.get('source', 'unknown')}`)",
            "",
            "| Scope | CVE | Observed Version / Build | Required Baseline | Status | Confidence |",
            "| :--- | :--- | :--- | :--- | :--- | :--- |",
        ]
    )
    for a in report_data["patch_audit"].get("assessments", []):
        lines.append(
            f"| `{a['target_scope']}` | `{a['cve_id']}` | `{a['observed_version']}` | "
            f"`{a['required_baseline']}` | **{a['status']}** | {a['confidence']} |"
        )

    intersections = report_data["patch_audit"].get("chain_intersections", [])
    if intersections:
        lines.extend(
            [
                "",
                "### Three-CVE Chain Version Intersection",
                "",
                "| Scope | Stage 1 (`85046`) | Stage 2 (`87491`) | Stage 3 (`85880`) | Joint Chain Verdict | Confidence |",
                "| :--- | :--- | :--- | :--- | :--- | :--- |",
            ]
        )
        for ix in intersections:
            lines.append(
                f"| `{ix['target_scope']}` | `{ix['stage1_status']}` | `{ix['stage2_status']}` | "
                f"`{ix['stage3_status']}` | **{ix['full_chain_status']}** | {ix['confidence']} |"
            )
        lines.append("")
        for ix in intersections:
            lines.append(f"- **`{ix['target_scope']}` Intersection Rationale:** {ix['rationale']}")

    lines.extend(
        [
            "",
            "### Per-CVE Assessment Notes & Limitations",
        ]
    )
    for a in report_data["patch_audit"].get("assessments", []):
        lines.append(f"- **`{a['target_scope']}` / `{a['cve_id']}`:** {a['rationale']}")
    for lim in report_data["patch_audit"].get("limitations", []):
        lines.append(f"- *Limitation:* {lim}")

    lines.extend(
        [
            "",
            "## 3. Offline Telemetry Summary (Classification B — Synthetic Fixture Analysis)",
            "",
            "| Fixture Source | Format | Process Events | Time Span (UTC) | Browser Children | Suspicious Pairs |",
            "| :--- | :--- | :--- | :--- | :--- | :--- |",
        ]
    )
    for t in report_data.get("telemetry_overview", []):
        span = f"{t['earliest_utc'] or 'n/a'} to {t['latest_utc'] or 'n/a'}"
        lines.append(
            f"| `{t['source_path']}` | `{t['source_format']}` | {t['process_creation_events']} | "
            f"`{span}` | {len(t['browser_child_relationships'])} | {len(t['suspicious_parent_child_pairs'])} |"
        )

    det = report_data.get("detection_summary", {})
    by_sev = det.get("by_severity", {})
    lines.extend(
        [
            "",
            "## 4. Behavioral Detection Findings (Classification C — Technical Inference)",
            "",
            f"- **Total Alerts:** `{det.get('total_findings', 0)}` "
            f"(`critical`: {by_sev.get('critical', 0)}, `high`: {by_sev.get('high', 0)}, "
            f"`medium`: {by_sev.get('medium', 0)}, `low`: {by_sev.get('low', 0)})",
            "",
        ]
    )

    if not det.get("findings"):
        lines.append("_No behavioral detection rules fired on the supplied telemetry._")
    else:
        for f in det["findings"]:
            lines.extend(
                [
                    f"### `{f['finding_id']}` — {f['rule_name']} (`{f['rule_id']}`)",
                    f"- **Tactic:** `{f['tactic']}` | **Severity:** `{f['severity']}` | "
                    f"**Confidence:** `{f['confidence']}` | **CVE Exploitation Proven:** `{f['cve_exploitation_proven']}`",
                    f"- **Timestamp (UTC):** `{f['timestamp_utc']}` | **Host:** `{f['computer'] or 'n/a'}`",
                    f"- **Lineage:** `{f['parent_image']}` -> `{f['image']}`",
                    f"- **Parent Command Line:** `{f['parent_command_line'] or 'n/a'}`",
                    f"- **Child Command Line:** `{f['command_line'] or 'n/a'}`",
                    f"- **Context:** User `{f['user'] or 'n/a'}`, Integrity `{f['integrity_level'] or 'n/a'}`, "
                    f"Correlated GUIDs `{', '.join(f['correlated_guids']) or 'none'}`",
                    "- **Why Flagged:**",
                ]
            )
            for reason in f.get("explanation", []):
                lines.append(f"  - {reason}")
            if f.get("false_positives"):
                lines.append("- **False-Positive Considerations:**")
                for fp in f["false_positives"]:
                    lines.append(f"  - {fp}")
            if f.get("blind_spots"):
                lines.append("- **Known Blind Spots:**")
                for bs in f["blind_spots"]:
                    lines.append(f"  - {bs}")
            if f.get("investigation_steps"):
                lines.append("- **Recommended Investigation Steps:**")
                for st in f["investigation_steps"]:
                    lines.append(f"  - {st}")
            lines.append("")

    lines.extend(
        [
            "## 5. Collected Evidence Manifest (SHA-256 Verified & Redacted)",
            "",
            "| ID | Artifact | Classification | Meaning | Size (B) | SHA-256 |",
            "| :--- | :--- | :---: | :--- | ---: | :--- |",
        ]
    )
    for item in report_data.get("evidence_manifest", {}).get("items", []):
        lines.append(
            f"| `{item['evidence_id']}` | `{item['display_path']}` | `{item['epistemic_category']}` | "
            f"{item.get('classification_meaning', '')} | {item['size_bytes']} | `{item['sha256']}` |"
        )
    lines.append("")
    return "\n".join(lines)


def write_reports(
    report_data: dict[str, Any],
    json_output_path: str | Path | None = None,
    markdown_output_path: str | Path | None = None,
) -> dict[str, str]:
    """Write JSON and/or Markdown reports to disk and return written paths."""
    written: dict[str, str] = {}
    if json_output_path is not None:
        jpath = Path(json_output_path)
        jpath.parent.mkdir(parents=True, exist_ok=True)
        jpath.write_text(json.dumps(report_data, indent=2) + "\n", encoding="utf-8")
        written["json"] = str(jpath)
    if markdown_output_path is not None:
        mpath = Path(markdown_output_path)
        mpath.parent.mkdir(parents=True, exist_ok=True)
        mpath.write_text(render_markdown_report(report_data), encoding="utf-8")
        written["markdown"] = str(mpath)
    return written
