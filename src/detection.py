"""Module C — Detection Engine.

Evaluates normalized Sysmon process-creation telemetry against transparent,
configurable JSON rules with severity, confidence, explanations, blind spots,
investigation steps, and explicit false-positive considerations.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
import json
from pathlib import Path
import re
from typing import Any

from src.telemetry import ProcessEvent

MAX_RULES_BYTES = 5 * 1024 * 1024
VALID_SEVERITIES = {"low", "medium", "high", "critical"}
VALID_CONFIDENCES = {"low", "medium", "high"}
ZERO_GUID_RE = re.compile(r"^\{?0+(?:-0+)*\}?$")


def is_meaningful_guid(guid: str) -> bool:
    """Return True if guid is non-empty and not an all-zero placeholder Sysmon GUID."""
    cleaned = str(guid or "").strip()
    if not cleaned:
        return False
    return ZERO_GUID_RE.match(cleaned) is None


def time_near(parent: ProcessEvent, child: ProcessEvent, max_seconds: int = 120) -> bool:
    """Return True if child occurred at or after parent within max_seconds."""
    t_parent = parent.parsed_time()
    t_child = child.parsed_time()
    if t_parent is None or t_child is None:
        return False
    delta = (t_child - t_parent).total_seconds()
    return 0.0 <= delta <= float(max_seconds)


@dataclass
class DetectionFinding:
    finding_id: str
    rule_id: str
    rule_name: str
    tactic: str
    severity: str
    confidence: str
    timestamp_utc: str
    computer: str
    parent_image: str
    parent_command_line: str
    image: str
    command_line: str
    user: str
    integrity_level: str
    process_guid: str
    objective: str = ""
    explanation: list[str] = field(default_factory=list)
    correlated_guids: list[str] = field(default_factory=list)
    false_positives: list[str] = field(default_factory=list)
    blind_spots: list[str] = field(default_factory=list)
    investigation_steps: list[str] = field(default_factory=list)
    cve_exploitation_proven: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def load_detection_rules(config_path: str | Path) -> dict[str, Any]:
    path = Path(config_path)
    if not path.is_file():
        raise FileNotFoundError(f"Detection rules file not found: {path}")
    if path.stat().st_size > MAX_RULES_BYTES:
        raise ValueError(f"Detection rules file exceeds {MAX_RULES_BYTES} bytes safety threshold")

    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("rules"), list):
        raise ValueError("Detection configuration must contain a 'rules' list")

    raw_window = data.get("correlation_window_seconds", 120)
    if isinstance(raw_window, bool) or not isinstance(raw_window, int) or not (1 <= raw_window <= 86400):
        raise ValueError("correlation_window_seconds must be an integer between 1 and 86400")

    for rule in data["rules"]:
        if not isinstance(rule, dict) or not rule.get("id") or not rule.get("name"):
            raise ValueError("Each detection rule must define non-empty 'id' and 'name'")
        sev = str(rule.get("severity", "")).lower()
        conf = str(rule.get("confidence", "")).lower()
        if sev not in VALID_SEVERITIES:
            raise ValueError(f"Rule {rule['id']} has invalid severity '{sev}'")
        if conf not in VALID_CONFIDENCES:
            raise ValueError(f"Rule {rule['id']} has invalid confidence '{conf}'")
    return data


def _contains_any(text: str, needles: list[str]) -> list[str]:
    lower = text.lower()
    return [n for n in needles if n.lower() in lower]


def evaluate_detections(
    events: list[ProcessEvent],
    rules_config: dict[str, Any],
) -> list[DetectionFinding]:
    """Run all enabled rules against normalized process creation events."""
    proc_events = [ev for ev in events if ev.event_id == 1]
    window_sec = int(rules_config.get("correlation_window_seconds", 120))
    if window_sec < 1:
        raise ValueError("correlation_window_seconds must be positive")
    rules = rules_config.get("rules", [])
    findings: list[DetectionFinding] = []
    seq = 1

    for ev in proc_events:
        p_name = ev.parent_image_name
        c_name = ev.image_name

        for rule in rules:
            if not rule.get("enabled", True):
                continue

            parent_allow = {x.lower() for x in rule.get("parent_images", [])}
            if parent_allow and p_name not in parent_allow:
                continue

            child_exclude = {x.lower() for x in rule.get("exclude_child_images", [])}
            if c_name in child_exclude:
                continue

            child_allow = {x.lower() for x in rule.get("child_images", [])}
            if child_allow and c_name not in child_allow:
                continue

            req_parent_sub = [str(x) for x in rule.get("require_parent_cmdline_substrings", [])]
            if req_parent_sub:
                matched_parent_sub = _contains_any(ev.parent_command_line, req_parent_sub)
                if len(matched_parent_sub) < len(req_parent_sub):
                    continue

            cmd_keywords = [str(x) for x in rule.get("command_keywords", [])]
            matched_keywords: list[str] = []
            if cmd_keywords:
                matched_keywords = _contains_any(ev.command_line, cmd_keywords)
                if not matched_keywords:
                    continue

            rule_ils = {str(x).lower() for x in rule.get("integrity_levels", [])}
            rule_users = {str(x).lower() for x in rule.get("users", [])}
            if rule_ils or rule_users:
                il_match = bool(rule_ils and ev.integrity_level.lower() in rule_ils)
                user_match = bool(rule_users and ev.user.lower() in rule_users)
                if not (il_match or user_match):
                    continue

            reasons: list[str] = [
                f"Parent process '{p_name or ev.parent_image}' spawned '{c_name or ev.image}' matching rule {rule['id']}."
            ]
            if req_parent_sub:
                reasons.append(
                    f"Parent command line matched required sandbox flag(s): {', '.join(req_parent_sub)}."
                )
            if matched_keywords:
                reasons.append(
                    f"Child command line contained network/transfer indicator(s): {', '.join(matched_keywords)}."
                )
            if rule_ils and ev.integrity_level.lower() in rule_ils:
                reasons.append(f"Child executed with elevated integrity level '{ev.integrity_level}'.")
            if rule_users and ev.user.lower() in rule_users:
                reasons.append(f"Child executed under privileged account '{ev.user}'.")

            correlated: list[str] = [ev.process_guid] if is_meaningful_guid(ev.process_guid) else []
            confidence = str(rule.get("confidence", "medium")).lower()

            if rule.get("correlate_descendant_network"):
                desc_allow = {str(x).lower() for x in rule.get("descendant_images", [])}
                net_ind = [str(x) for x in rule.get("network_indicators", [])]
                direct_net = _contains_any(ev.command_line, net_ind)
                if direct_net:
                    reasons.append(
                        f"Command line directly referenced network retrieval indicator(s): {', '.join(direct_net)}."
                    )
                    confidence = "high"

                if is_meaningful_guid(ev.process_guid):
                    for candidate in proc_events:
                        if candidate is ev or not is_meaningful_guid(candidate.parent_process_guid):
                            continue
                        if ev.computer and candidate.computer and ev.computer.lower() != candidate.computer.lower():
                            continue
                        if candidate.parent_process_guid.strip().lower() != ev.process_guid.strip().lower():
                            continue
                        if not time_near(ev, candidate, max_seconds=window_sec):
                            continue
                        if desc_allow and candidate.image_name not in desc_allow:
                            continue
                        desc_net = _contains_any(candidate.command_line, net_ind)
                        if desc_net:
                            reasons.append(
                                f"Correlated descendant '{candidate.image_name}' ({candidate.process_guid}) "
                                f"within {window_sec}s invoked network indicator(s): {', '.join(desc_net)}."
                            )
                            if is_meaningful_guid(candidate.process_guid) and candidate.process_guid not in correlated:
                                correlated.append(candidate.process_guid)
                            confidence = "high"

            findings.append(
                DetectionFinding(
                    finding_id=f"FIND-{seq:04d}",
                    rule_id=str(rule["id"]),
                    rule_name=str(rule["name"]),
                    tactic=str(rule.get("tactic", "Execution")),
                    severity=str(rule["severity"]).lower(),
                    confidence=confidence,
                    timestamp_utc=ev.timestamp_utc,
                    computer=ev.computer,
                    parent_image=ev.parent_image,
                    parent_command_line=ev.parent_command_line,
                    image=ev.image,
                    command_line=ev.command_line,
                    user=ev.user,
                    integrity_level=ev.integrity_level,
                    process_guid=ev.process_guid,
                    objective=str(rule.get("objective", rule.get("description", ""))),
                    explanation=reasons,
                    correlated_guids=correlated,
                    false_positives=[str(fp) for fp in rule.get("false_positives", [])],
                    blind_spots=[str(bs) for bs in rule.get("blind_spots", [])],
                    investigation_steps=[str(st) for st in rule.get("investigation_steps", [])],
                    cve_exploitation_proven=False,
                )
            )
            seq += 1

    return findings
