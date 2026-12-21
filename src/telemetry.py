"""Module B — Telemetry Collection and Analysis.

Offline parser and process-lineage analyzer for Sysmon Event ID 1 (Process Creation)
records stored in JSON array, NDJSON/JSONL, or Windows Event XML formats.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Any
import xml.etree.ElementTree as ET

MAX_TELEMETRY_BYTES = 20 * 1024 * 1024
KNOWN_BROWSERS = {"chrome.exe", "msedge.exe", "brave.exe"}
SUSPICIOUS_CHILDREN = {
    "cmd.exe",
    "powershell.exe",
    "pwsh.exe",
    "wscript.exe",
    "cscript.exe",
    "curl.exe",
    "bitsadmin.exe",
    "certutil.exe",
    "rundll32.exe",
    "regsvr32.exe",
    "mshta.exe",
    "whoami.exe",
}


def windows_basename(path_str: str) -> str:
    """Extract lowercase executable basename across Windows and POSIX separators."""
    cleaned = str(path_str or "").replace("/", "\\").rstrip("\\")
    if not cleaned:
        return ""
    return cleaned.split("\\")[-1].lower()


def parse_utc_timestamp(raw: str) -> datetime | None:
    """Parse Sysmon UtcTime ('YYYY-MM-DD HH:MM:SS.fff') or ISO-8601 timestamps into UTC."""
    text = str(raw or "").strip()
    if not text:
        return None
    normalized = text.replace("Z", "+00:00")
    if " " in normalized and "T" not in normalized:
        normalized = normalized.replace(" ", "T", 1)
    try:
        dt = datetime.fromisoformat(normalized)
        return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)
    except ValueError:
        return None


@dataclass
class ProcessEvent:
    event_id: int = 1
    record_id: str = ""
    timestamp_utc: str = ""
    computer: str = ""
    image: str = ""
    parent_image: str = ""
    command_line: str = ""
    parent_command_line: str = ""
    process_guid: str = ""
    parent_process_guid: str = ""
    pid: str = ""
    ppid: str = ""
    user: str = ""
    integrity_level: str = ""
    hashes: str = ""
    source_format: str = ""

    @property
    def image_name(self) -> str:
        return windows_basename(self.image)

    @property
    def parent_image_name(self) -> str:
        return windows_basename(self.parent_image)

    def parsed_time(self) -> datetime | None:
        return parse_utc_timestamp(self.timestamp_utc)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class TelemetrySummary:
    source_path: str
    source_format: str
    total_events: int
    process_creation_events: int
    earliest_utc: str
    latest_utc: str
    unique_hosts: list[str] = field(default_factory=list)
    browser_child_relationships: list[dict[str, str]] = field(default_factory=list)
    suspicious_parent_child_pairs: list[dict[str, str]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _pick_str(mapping: dict[str, Any], *keys: str, default: str = "") -> str:
    for key in keys:
        if key in mapping and mapping[key] is not None:
            return str(mapping[key]).strip()
    return default


def normalize_json_event(raw: dict[str, Any], fmt: str = "json") -> ProcessEvent:
    if not isinstance(raw, dict):
        raise ValueError("Each JSON telemetry record must be an object")
    ev_id_raw = _pick_str(raw, "event_id", "EventID", default="1")
    try:
        ev_id = int(ev_id_raw)
    except ValueError as exc:
        raise ValueError(f"Invalid event_id '{ev_id_raw}'") from exc

    return ProcessEvent(
        event_id=ev_id,
        record_id=_pick_str(raw, "record_id", "EventRecordID"),
        timestamp_utc=_pick_str(raw, "timestamp_utc", "UtcTime", "@timestamp"),
        computer=_pick_str(raw, "computer", "Computer", "host"),
        image=_pick_str(raw, "image", "Image"),
        parent_image=_pick_str(raw, "parent_image", "ParentImage"),
        command_line=_pick_str(raw, "command_line", "CommandLine"),
        parent_command_line=_pick_str(raw, "parent_command_line", "ParentCommandLine"),
        process_guid=_pick_str(raw, "process_guid", "ProcessGuid"),
        parent_process_guid=_pick_str(raw, "parent_process_guid", "ParentProcessGuid"),
        pid=_pick_str(raw, "pid", "ProcessId"),
        ppid=_pick_str(raw, "ppid", "ParentProcessId"),
        user=_pick_str(raw, "user", "User"),
        integrity_level=_pick_str(raw, "integrity_level", "IntegrityLevel"),
        hashes=_pick_str(raw, "hashes", "Hashes"),
        source_format=fmt,
    )


def _strip_ns(tag: str) -> str:
    return tag.split("}", 1)[-1] if "}" in tag else tag


def parse_sysmon_xml(xml_text: str) -> list[ProcessEvent]:
    """Safely parse Sysmon XML event exports without external entity expansion."""
    upper_head = xml_text[:4096].upper()
    if "<!DOCTYPE" in upper_head or "<!ENTITY" in upper_head:
        raise ValueError("XML DOCTYPE and ENTITY declarations are disallowed for safe offline parsing")

    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError as exc:
        raise ValueError(f"Malformed Sysmon XML input: {exc}") from exc

    event_nodes: list[ET.Element] = []
    if _strip_ns(root.tag) == "Event":
        event_nodes.append(root)
    else:
        for elem in root.iter():
            if _strip_ns(elem.tag) == "Event":
                event_nodes.append(elem)

    events: list[ProcessEvent] = []
    for ev_node in event_nodes:
        ev_id = 0
        record_id = ""
        computer = ""
        data_map: dict[str, str] = {}

        for child in ev_node:
            cname = _strip_ns(child.tag)
            if cname == "System":
                for sys_elem in child:
                    sname = _strip_ns(sys_elem.tag)
                    if sname == "EventID" and sys_elem.text:
                        try:
                            ev_id = int(sys_elem.text.strip())
                        except ValueError:
                            ev_id = 0
                    elif sname == "EventRecordID" and sys_elem.text:
                        record_id = sys_elem.text.strip()
                    elif sname == "Computer" and sys_elem.text:
                        computer = sys_elem.text.strip()
            elif cname == "EventData":
                for data_elem in child:
                    if _strip_ns(data_elem.tag) == "Data":
                        key = data_elem.attrib.get("Name", "").strip()
                        val = (data_elem.text or "").strip()
                        if key:
                            data_map[key] = val

        data_map.setdefault("EventID", str(ev_id or 1))
        if record_id:
            data_map.setdefault("EventRecordID", record_id)
        if computer:
            data_map.setdefault("Computer", computer)
        events.append(normalize_json_event(data_map, fmt="xml"))
    return events


def load_telemetry_file(path: str | Path) -> list[ProcessEvent]:
    """Load and normalize process events from JSON, NDJSON, or Sysmon XML files."""
    file_path = Path(path)
    if not file_path.is_file():
        raise FileNotFoundError(f"Telemetry file not found: {file_path}")
    size = file_path.stat().st_size
    if size > MAX_TELEMETRY_BYTES:
        raise ValueError(f"Telemetry file exceeds {MAX_TELEMETRY_BYTES} bytes safety threshold")

    raw_text = file_path.read_text(encoding="utf-8-sig").strip()
    if not raw_text:
        return []

    if raw_text.startswith("<") or file_path.suffix.lower() == ".xml":
        return parse_sysmon_xml(raw_text)

    if raw_text.startswith("["):
        parsed = json.loads(raw_text)
        if not isinstance(parsed, list):
            raise ValueError("Expected top-level JSON array of event records")
        return [normalize_json_event(item, fmt="json") for item in parsed]

    records: list[ProcessEvent] = []
    for line_no, line in enumerate(raw_text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped:
            continue
        try:
            obj = json.loads(stripped)
        except json.JSONDecodeError as exc:
            raise ValueError(f"Malformed NDJSON at line {line_no}: {exc}") from exc
        records.append(normalize_json_event(obj, fmt="ndjson"))
    return records


def summarize_telemetry(events: list[ProcessEvent], source_path: str = "<memory>") -> TelemetrySummary:
    """Analyze process creation lineage and flag suspicious browser parent-child relationships."""
    proc_events = [ev for ev in events if ev.event_id == 1]
    timestamps = sorted(dt for dt in (ev.parsed_time() for ev in proc_events) if dt is not None)
    earliest = timestamps[0].isoformat().replace("+00:00", "Z") if timestamps else ""
    latest = timestamps[-1].isoformat().replace("+00:00", "Z") if timestamps else ""
    hosts = sorted({ev.computer for ev in proc_events if ev.computer})
    fmt = events[0].source_format if events else "empty"

    browser_children: list[dict[str, str]] = []
    suspicious_pairs: list[dict[str, str]] = []

    for ev in proc_events:
        p_name = ev.parent_image_name
        c_name = ev.image_name
        if p_name in KNOWN_BROWSERS:
            entry = {
                "timestamp_utc": ev.timestamp_utc,
                "parent_image": ev.parent_image,
                "image": ev.image,
                "command_line": ev.command_line,
                "process_guid": ev.process_guid,
                "integrity_level": ev.integrity_level,
                "user": ev.user,
            }
            browser_children.append(entry)
            is_renderer_parent = "--type=renderer" in ev.parent_command_line.lower()
            is_unusual_child = c_name in SUSPICIOUS_CHILDREN or (is_renderer_parent and c_name not in KNOWN_BROWSERS)
            if is_unusual_child:
                suspicious_pairs.append(entry)

    return TelemetrySummary(
        source_path=str(source_path),
        source_format=fmt,
        total_events=len(events),
        process_creation_events=len(proc_events),
        earliest_utc=earliest,
        latest_utc=latest,
        unique_hosts=hosts,
        browser_child_relationships=browser_children,
        suspicious_parent_child_pairs=suspicious_pairs,
    )


def format_investigation_table(summary: TelemetrySummary) -> str:
    """Produce a concise, analyst-readable text summary of analyzed process telemetry."""
    lines = [
        f"Telemetry Source : {summary.source_path} ({summary.source_format})",
        f"Events Analyzed  : {summary.process_creation_events} process creation / {summary.total_events} total",
        f"Window (UTC)     : {summary.earliest_utc or 'n/a'} -> {summary.latest_utc or 'n/a'}",
        f"Observed Hosts   : {', '.join(summary.unique_hosts) or 'unspecified'}",
        f"Browser Children : {len(summary.browser_child_relationships)} total ({len(summary.suspicious_parent_child_pairs)} suspicious)",
    ]
    for idx, item in enumerate(summary.suspicious_parent_child_pairs, start=1):
        lines.append(
            f"  [{idx}] {item['timestamp_utc']} | {windows_basename(item['parent_image'])} -> "
            f"{windows_basename(item['image'])} | IL={item['integrity_level'] or 'n/a'} | cmd={item['command_line']}"
        )
    return "\n".join(lines)
