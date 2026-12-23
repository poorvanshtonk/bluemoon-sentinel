"""Module A — Environment and Patch Auditor.

Performs read-only inspection of the local operating system, installed Chromium
browser versions, optional offline Windows build inventories, and optional V8
Git commit provenance against verified vendor patch baselines.

Evaluates three-CVE chain version intersection explicitly so satisfying one
version condition never implies full-chain vulnerability.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
import json
from pathlib import Path
import platform
import plistlib
import re
import subprocess
from typing import Any

MAX_CONFIG_BYTES = 5 * 1024 * 1024
VERSION_PATTERN = re.compile(r"^\d+(?:\.\d+){1,4}$")


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def parse_version_tuple(version_str: str) -> tuple[int, ...] | None:
    """Parse a dotted numeric version string into an integer tuple.

    Returns None if the string is empty or contains non-numeric components,
    preventing unsound string comparisons.
    """
    cleaned = str(version_str or "").strip()
    if not VERSION_PATTERN.match(cleaned):
        return None
    return tuple(int(part) for part in cleaned.split("."))


def compare_versions(observed: str, baseline: str) -> int | None:
    """Compare two dotted numeric versions.

    Returns:
      -1 if observed < baseline
       0 if observed == baseline
       1 if observed > baseline
      None if either version cannot be parsed safely.
    """
    obs_tuple = parse_version_tuple(observed)
    base_tuple = parse_version_tuple(baseline)
    if obs_tuple is None or base_tuple is None:
        return None
    max_len = max(len(obs_tuple), len(base_tuple))
    padded_obs = obs_tuple + (0,) * (max_len - len(obs_tuple))
    padded_base = base_tuple + (0,) * (max_len - len(base_tuple))
    if padded_obs < padded_base:
        return -1
    if padded_obs > padded_base:
        return 1
    return 0


@dataclass
class BrowserRecord:
    product: str
    version: str
    path: str
    source: str
    collected_utc: str


@dataclass
class PatchAssessment:
    cve_id: str
    component: str
    target_scope: str
    observed_version: str
    required_baseline: str
    status: str
    confidence: str
    rationale: str
    source_url: str
    assessed_utc: str


@dataclass
class ChainIntersectionSummary:
    target_scope: str
    stage1_status: str
    stage2_status: str
    stage3_status: str
    full_chain_status: str
    confidence: str
    rationale: str


@dataclass
class EnvironmentAuditResult:
    schema: str = "bluemoon-sentinel-patch-audit-v1"
    collected_utc: str = ""
    host_os: dict[str, Any] = field(default_factory=dict)
    browsers: list[BrowserRecord] = field(default_factory=list)
    assessments: list[PatchAssessment] = field(default_factory=list)
    chain_intersections: list[ChainIntersectionSummary] = field(default_factory=list)
    v8_provenance: list[dict[str, Any]] = field(default_factory=list)
    windows_validation_executed_live: bool = False
    limitations: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _read_bounded_json(path: str | Path, label: str) -> Any:
    file_path = Path(path)
    if not file_path.is_file():
        raise FileNotFoundError(f"{label} file not found: {file_path}")
    if file_path.stat().st_size > MAX_CONFIG_BYTES:
        raise ValueError(f"{label} exceeds {MAX_CONFIG_BYTES} bytes safety limit")
    return json.loads(file_path.read_text(encoding="utf-8"))


def load_patch_baselines(config_path: str | Path) -> dict[str, Any]:
    data = _read_bounded_json(config_path, "Patch baseline configuration")
    if not isinstance(data, dict) or not isinstance(data.get("vulnerabilities"), dict):
        raise ValueError("Invalid patch baseline configuration: missing 'vulnerabilities' object")
    return data


def detect_local_os() -> dict[str, Any]:
    """Read-only inspection of the current host operating system."""
    ts = utc_now_iso()
    sys_name = platform.system()
    info: dict[str, Any] = {
        "system": sys_name,
        "release": platform.release(),
        "version": platform.version(),
        "machine": platform.machine(),
        "python_version": platform.python_version(),
        "source": "python.platform",
        "collected_utc": ts,
    }
    if sys_name == "Darwin":
        mac_ver = platform.mac_ver()[0]
        if mac_ver:
            info["macos_version"] = mac_ver
            info["source"] = "python.platform.mac_ver"
    elif sys_name == "Windows":
        win_ver = platform.win32_ver()
        info["windows_release"] = win_ver[0]
        info["windows_version"] = win_ver[1]
        info["source"] = "python.platform.win32_ver"
    return info


def detect_local_browsers(system_name: str | None = None) -> list[BrowserRecord]:
    """Read-only detection of locally installed Google Chrome version."""
    sys_name = system_name or platform.system()
    ts = utc_now_iso()
    records: list[BrowserRecord] = []

    if sys_name == "Darwin":
        plist_candidates = [
            Path("/Applications/Google Chrome.app/Contents/Info.plist"),
            Path.home() / "Applications/Google Chrome.app/Contents/Info.plist",
        ]
        for plist_path in plist_candidates:
            if plist_path.is_file():
                try:
                    with plist_path.open("rb") as fh:
                        plist_data = plistlib.load(fh)
                    ver = str(plist_data.get("CFBundleShortVersionString", "")).strip()
                    records.append(
                        BrowserRecord(
                            product="Google Chrome",
                            version=ver or "unknown",
                            path=str(plist_path.parent.parent),
                            source="macos_bundle_info_plist",
                            collected_utc=ts,
                        )
                    )
                except (OSError, plistlib.InvalidFileException):
                    records.append(
                        BrowserRecord(
                            product="Google Chrome",
                            version="unknown",
                            path=str(plist_path),
                            source="macos_bundle_info_plist_unreadable",
                            collected_utc=ts,
                        )
                    )
    elif sys_name == "Linux":
        for binary in ("google-chrome", "google-chrome-stable", "chromium"):
            try:
                proc = subprocess.run(
                    [binary, "--version"],
                    capture_output=True,
                    text=True,
                    timeout=5,
                    check=False,
                )
                if proc.returncode == 0 and proc.stdout.strip():
                    tokens = proc.stdout.strip().split()
                    ver = next((t for t in tokens if parse_version_tuple(t) is not None), "unknown")
                    records.append(
                        BrowserRecord(
                            product="Google Chrome",
                            version=ver,
                            path=binary,
                            source="cli_version_flag",
                            collected_utc=ts,
                        )
                    )
                    break
            except (OSError, subprocess.TimeoutExpired):
                continue
    return records


def evaluate_browser_cve(
    cve_id: str,
    cve_meta: dict[str, Any],
    os_name: str,
    browsers: list[BrowserRecord],
    target_scope: str = "local_host",
) -> list[PatchAssessment]:
    """Evaluate browser versions against platform-specific CVE fixed baselines.

    Avoids marking a Windows or macOS installation as patched based on a lower
    Linux version when Google announces a split rollout (e.g., .82 on Linux vs.
    .82/.83 on Windows and Mac).
    """
    ts = utc_now_iso()
    chrome_baselines = cve_meta.get("fixed_browser_versions", {}).get("Google Chrome", {})
    baseline_ver = chrome_baselines.get(os_name, "")
    split_floors = cve_meta.get("split_rollout_floor_versions", {}).get("Google Chrome", {})
    split_floor_ver = split_floors.get(os_name, "")
    source_url = str(cve_meta.get("advisory_url") or cve_meta.get("source_url", ""))
    component = str(cve_meta.get("product", "Chromium V8"))

    if not baseline_ver:
        return [
            PatchAssessment(
                cve_id=cve_id,
                component=component,
                target_scope=target_scope,
                observed_version="n/a",
                required_baseline="unconfigured",
                status="unknown_baseline",
                confidence="Low confidence",
                rationale=f"No verified Google Chrome baseline configured for OS '{os_name}'.",
                source_url=source_url,
                assessed_utc=ts,
            )
        ]

    chrome_records = [b for b in browsers if "chrome" in b.product.lower()]
    if not chrome_records:
        return [
            PatchAssessment(
                cve_id=cve_id,
                component=component,
                target_scope=target_scope,
                observed_version="not_detected",
                required_baseline=baseline_ver,
                status="not_installed_or_not_detected",
                confidence="Medium confidence",
                rationale="Google Chrome was not detected in standard read-only application paths.",
                source_url=source_url,
                assessed_utc=ts,
            )
        ]

    results: list[PatchAssessment] = []
    for record in chrome_records:
        cmp_res = compare_versions(record.version, baseline_ver)
        if cmp_res is None:
            status = "unknown_version_format"
            conf = "Low confidence"
            rationale = (
                f"Observed version '{record.version}' could not be parsed as a valid dotted release; "
                "refusing to guess vulnerability state."
            )
        elif cmp_res >= 0:
            status = "patched"
            conf = "High confidence"
            rationale = (
                f"Observed Google Chrome {record.version} on {os_name} meets or exceeds the verified "
                f"platform-specific fixed baseline {baseline_ver} ({cve_meta.get('advisory_date', 'vendor advisory')})."
            )
        elif split_floor_ver and (split_cmp := compare_versions(record.version, split_floor_ver)) is not None and split_cmp >= 0:
            status = "ambiguous_split_rollout_requires_platform_target"
            conf = "Medium confidence"
            rationale = (
                f"Observed Google Chrome {record.version} on {os_name} falls inside Google's split desktop rollout "
                f"({split_floor_ver}/{baseline_ver.split('.')[-1]} for Windows/Mac vs. {split_floor_ver} for Linux). "
                f"Refusing to mark {os_name} as patched using the Linux floor; update to >= {baseline_ver}."
            )
        else:
            floor_shown = split_floor_ver or baseline_ver
            status = "outdated_below_verified_baseline"
            conf = "High confidence"
            rationale = (
                f"Observed Google Chrome {record.version} on {os_name} is older than verified fixed release "
                f"{floor_shown} (platform target {baseline_ver}, {cve_meta.get('advisory_date', 'vendor advisory')})."
            )
        results.append(
            PatchAssessment(
                cve_id=cve_id,
                component=component,
                target_scope=target_scope,
                observed_version=record.version,
                required_baseline=baseline_ver,
                status=status,
                confidence=conf,
                rationale=rationale,
                source_url=source_url,
                assessed_utc=ts,
            )
        )
    return results


def evaluate_chain_intersection(
    assessments: list[PatchAssessment],
    target_scope: str,
) -> ChainIntersectionSummary:
    """Assess joint exposure across all three BlueMoon stages for a single target scope.

    Satisfying one outdated version condition never establishes full-chain exposure:
    full browser-to-SYSTEM chain execution requires concurrent exposure across
    Stage 1 (CVE-2026-85046), Stage 2 (CVE-2026-87491), and Stage 3 (CVE-2026-85880).
    """
    by_cve = {a.cve_id: a.status for a in assessments if a.target_scope == target_scope}
    s1 = by_cve.get("CVE-2026-85046", "unassessed")
    s2 = by_cve.get("CVE-2026-87491", "unassessed")
    s3 = by_cve.get("CVE-2026-85880", "unassessed")

    unpatched_browser_states = {
        "outdated_below_verified_baseline",
        "ambiguous_split_rollout_requires_platform_target",
    }

    if s3 == "not_applicable_host_os":
        if s1 in unpatched_browser_states or s2 in unpatched_browser_states:
            verdict = "partial_browser_exposure_non_windows_host"
            conf = "High confidence"
            rationale = (
                "One or more Chromium V8 baselines are outdated or below the platform target on this host, but full "
                "BlueMoon browser-to-Windows ALPC kernel escalation (CVE-2026-85880) is inapplicable on a non-Windows OS."
            )
        else:
            verdict = "chain_inapplicable_non_windows_host"
            conf = "High confidence"
            rationale = "Non-Windows host OS; Windows ALPC Stage 3 does not apply and local browser is not flagged outdated."
    elif "patched" in (s1, s2, s3):
        if s1 == "patched" and s2 == "patched" and s3 == "patched":
            verdict = "chain_remediated_all_stages_patched"
            conf = "High confidence"
            rationale = "All three CVE stages meet verified platform-specific vendor patch baselines."
        elif s1 == "patched" and s2 in unpatched_browser_states:
            verdict = "partial_exposure_stage1_patched_stage2_outdated"
            conf = "High confidence"
            rationale = (
                "Stage 1 (CVE-2026-85046) meets the platform baseline, interrupting the full 3-CVE sequence as reported, "
                "though Stage 2 (CVE-2026-87491) has not reached the platform-verified target and requires remediation."
            )
        else:
            verdict = "chain_broken_at_patched_stage"
            conf = "High confidence"
            rationale = (
                f"At least one required chain stage is verified patched (Stage 1={s1}, Stage 2={s2}, Stage 3={s3}), "
                "preventing full three-stage traversal while any remaining unpatched component still warrants updating."
            )
    elif s1 in unpatched_browser_states and s2 in unpatched_browser_states:
        if s3 == "unknown_requires_kb_verification":
            verdict = "browser_stages_outdated_kernel_kb_unverified"
            conf = "Low confidence"
            rationale = (
                "Browser is below both V8 baselines (CVE-2026-85046 and CVE-2026-87491), but Windows ALPC "
                "patch status (CVE-2026-85880) cannot be confirmed from build number alone without KB/UBR verification."
            )
        else:
            verdict = "potential_full_chain_exposure_requires_verification"
            conf = "Medium confidence"
            rationale = f"Both V8 stages are below baseline and Stage 3 status is '{s3}'."
    else:
        verdict = "inconclusive_missing_version_telemetry"
        conf = "Low confidence"
        rationale = f"Insufficient version or KB data to determine joint three-CVE exposure (S1={s1}, S2={s2}, S3={s3})."

    return ChainIntersectionSummary(
        target_scope=target_scope,
        stage1_status=s1,
        stage2_status=s2,
        stage3_status=s3,
        full_chain_status=verdict,
        confidence=conf,
        rationale=rationale,
    )


def audit_windows_inventory(
    inventory: dict[str, Any],
    baselines: dict[str, Any],
    target_label: str = "imported_windows_inventory",
) -> list[PatchAssessment]:
    """Audit an offline Windows build-inventory JSON record without overclaiming.

    Strictly enforces the rule that an OS build number alone (e.g., 19045 or 22000)
    never proves CVE-2026-85880 vulnerability without KB/hotfix verification.
    """
    if not isinstance(inventory, dict):
        raise ValueError("Windows inventory must be a JSON object")

    ts = utc_now_iso()
    vulns = baselines.get("vulnerabilities", {})
    assessments: list[PatchAssessment] = []

    raw_browsers = inventory.get("browsers", [])
    browser_records: list[BrowserRecord] = []
    if isinstance(raw_browsers, list):
        for b in raw_browsers:
            if not isinstance(b, dict):
                continue
            fname = str(b.get("filename", "")).lower()
            if fname == "chrome.exe" or "chrome" in str(b.get("product", "")).lower():
                browser_records.append(
                    BrowserRecord(
                        product="Google Chrome",
                        version=str(b.get("version", "unknown")),
                        path=str(b.get("path", "chrome.exe")),
                        source="offline_windows_inventory_json",
                        collected_utc=str(inventory.get("captured_utc", ts)),
                    )
                )

    for cve_id in ("CVE-2026-85046", "CVE-2026-87491"):
        if cve_id in vulns:
            assessments.extend(
                evaluate_browser_cve(cve_id, vulns[cve_id], "Windows", browser_records, target_scope=target_label)
            )

    win_cve = vulns.get("CVE-2026-85880", {})
    win_info = inventory.get("windows", {}) if isinstance(inventory.get("windows"), dict) else {}
    build_num = str(win_info.get("build_number", "unknown")).strip()
    version_str = str(win_info.get("version", "unknown")).strip()
    hotfixes_raw = win_info.get("recent_hotfixes", [])
    installed_kbs: set[str] = set()
    if isinstance(hotfixes_raw, list):
        for item in hotfixes_raw:
            if isinstance(item, dict) and item.get("hotfix_id"):
                installed_kbs.add(str(item["hotfix_id"]).strip().upper())
            elif isinstance(item, str):
                installed_kbs.add(item.strip().upper())

    verified_kbs = {kb.upper() for kb in win_cve.get("verified_september_2026_kbs", [])}
    matched_kbs = sorted(installed_kbs & verified_kbs)

    if matched_kbs:
        status = "patched"
        conf = "High confidence"
        rationale = (
            f"Windows build {build_num} lists verified September 2026 cumulative security update "
            f"{', '.join(matched_kbs)} addressing CVE-2026-85880."
        )
    else:
        status = "unknown_requires_kb_verification"
        conf = "Low confidence"
        rationale = (
            f"Windows build '{build_num}' (version '{version_str}') has no matching September 2026 KB "
            f"in recent_hotfixes ({sorted(installed_kbs) or 'none listed'}). Because cumulative updates "
            "may be superseded by newer rollups and OS build numbers alone cannot prove missing patches, "
            "manual UBR/KB verification against MSRC CVE-2026-85880 is required."
        )

    assessments.append(
        PatchAssessment(
            cve_id="CVE-2026-85880",
            component=str(win_cve.get("product", "Microsoft Windows ALPC Subsystem")),
            target_scope=target_label,
            observed_version=f"build={build_num}, kbs={sorted(installed_kbs) or ['none']}",
            required_baseline="September 2026 Cumulative Update (MSRC CVE-2026-85880)",
            status=status,
            confidence=conf,
            rationale=rationale,
            source_url=str(win_cve.get("source_url", "")),
            assessed_utc=ts,
        )
    )
    return assessments


def verify_v8_commit_provenance(
    repo_path: str | Path,
    cve_id: str,
    baselines: dict[str, Any],
) -> dict[str, Any]:
    """Read-only Git object database verification for an upstream V8 fixing commit."""
    checkout = Path(repo_path).resolve()
    if not checkout.is_dir():
        raise ValueError(f"Local V8 repository directory does not exist: {repo_path}")

    cve_meta = baselines.get("vulnerabilities", {}).get(cve_id)
    if not cve_meta or "upstream_patch" not in cve_meta:
        raise ValueError(f"No upstream V8 patch metadata configured for {cve_id}")

    patch_info = cve_meta["upstream_patch"]
    commit_sha = str(patch_info["commit_sha"])
    expected_files = set(patch_info.get("expected_files", []))

    def _run_git(*args: str) -> str:
        completed = subprocess.run(
            ["git", "-C", str(checkout), *args],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        if completed.returncode != 0:
            raise RuntimeError(completed.stderr.strip() or "git command failed")
        return completed.stdout.strip()

    resolved_sha = _run_git("rev-parse", "--verify", f"{commit_sha}^{{commit}}")
    changed_files = [
        line for line in _run_git("diff-tree", "--no-commit-id", "--name-only", "-r", commit_sha).splitlines() if line
    ]
    meta_lines = _run_git("show", "-s", "--format=%H%n%s%n%aI%n%cI", commit_sha).splitlines()

    return {
        "cve_id": cve_id,
        "upstream_commit": resolved_sha,
        "subject": meta_lines[1] if len(meta_lines) > 1 else "",
        "authored_utc": meta_lines[2] if len(meta_lines) > 2 else "",
        "committed_utc": meta_lines[3] if len(meta_lines) > 3 else "",
        "files_changed": changed_files,
        "expected_files_verified": expected_files.issubset(set(changed_files)),
        "source_url": cve_meta.get("source_url", ""),
        "verified_utc": utc_now_iso(),
        "live_exploitation_performed": False,
    }


def run_environment_audit(
    baselines_path: str | Path,
    windows_inventory_path: str | Path | None = None,
    v8_repo_path: str | Path | None = None,
) -> EnvironmentAuditResult:
    """Execute read-only host audit plus optional offline Windows/V8 provenance checks."""
    baselines = load_patch_baselines(baselines_path)
    vulns = baselines.get("vulnerabilities", {})
    host_os = detect_local_os()
    os_name = str(host_os.get("system", "Unknown"))
    browsers = detect_local_browsers(os_name)
    ts = utc_now_iso()

    assessments: list[PatchAssessment] = []
    scopes: list[str] = ["local_host"]
    for cve_id in ("CVE-2026-85046", "CVE-2026-87491"):
        if cve_id in vulns:
            assessments.extend(evaluate_browser_cve(cve_id, vulns[cve_id], os_name, browsers, "local_host"))

    if os_name != "Windows":
        win_cve = vulns.get("CVE-2026-85880", {})
        assessments.append(
            PatchAssessment(
                cve_id="CVE-2026-85880",
                component=str(win_cve.get("product", "Microsoft Windows ALPC Subsystem")),
                target_scope="local_host",
                observed_version=f"{os_name} {host_os.get('macos_version') or host_os.get('release', '')}".strip(),
                required_baseline="September 2026 Windows Cumulative Update",
                status="not_applicable_host_os",
                confidence="High confidence",
                rationale=(
                    f"Local host runs {os_name}; Windows ALPC kernel vulnerability CVE-2026-85880 "
                    "applies only to Microsoft Windows systems."
                ),
                source_url=str(win_cve.get("source_url", "")),
                assessed_utc=ts,
            )
        )
    else:
        win_cve = vulns.get("CVE-2026-85880", {})
        assessments.append(
            PatchAssessment(
                cve_id="CVE-2026-85880",
                component=str(win_cve.get("product", "Microsoft Windows ALPC Subsystem")),
                target_scope="local_host",
                observed_version=f"Windows {host_os.get('windows_version', 'unknown')}",
                required_baseline="September 2026 Windows Cumulative Update",
                status="unknown_requires_kb_verification",
                confidence="Low confidence",
                rationale="Supply a collect_inventory.ps1 JSON export via --windows-inventory to verify installed KBs.",
                source_url=str(win_cve.get("source_url", "")),
                assessed_utc=ts,
            )
        )

    limitations: list[str] = [
        "Read-only version comparison inspects file metadata and configured vendor baselines; it does not test binary exploitability.",
        "Full exploit-chain exposure requires the intersection of unpatched states across all three CVEs simultaneously.",
    ]
    if os_name != "Windows":
        limitations.append(
            f"Executed on {os_name}; live Windows kernel/ALPC state, AppContainer tokens, and Get-HotFix queries were not executed on a live Windows host."
        )

    if windows_inventory_path is not None:
        inv_data = _read_bounded_json(windows_inventory_path, "Windows inventory")
        assessments.extend(audit_windows_inventory(inv_data, baselines, target_label="offline_windows_inventory"))
        scopes.append("offline_windows_inventory")

    intersections = [evaluate_chain_intersection(assessments, scope) for scope in scopes]

    v8_checks: list[dict[str, Any]] = []
    if v8_repo_path is not None:
        for cve_id in ("CVE-2026-85046", "CVE-2026-87491"):
            v8_checks.append(verify_v8_commit_provenance(v8_repo_path, cve_id, baselines))

    return EnvironmentAuditResult(
        collected_utc=ts,
        host_os=host_os,
        browsers=browsers,
        assessments=assessments,
        chain_intersections=intersections,
        v8_provenance=v8_checks,
        windows_validation_executed_live=(os_name == "Windows"),
        limitations=limitations,
    )
