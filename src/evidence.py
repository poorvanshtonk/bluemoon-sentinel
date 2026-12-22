"""Module D — Evidence Management.

Records verifiable SHA-256 provenance, collection timestamps, and standardized
evidence classifications (A/B/C/D) for research artifacts while redacting
personal or sensitive strings in exported reports. Never fabricates evidence.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
from typing import Any

EVIDENCE_CLASSIFICATION_MAP = {
    "A": "A",
    "A_DIRECTLY_VERIFIED": "A",
    "A_PUBLIC_FACT": "A",
    "B": "B",
    "B_INDEPENDENTLY_CORROBORATED": "B",
    "B_REPRODUCED_OBSERVATION": "B",
    "C": "C",
    "C_TECHNICAL_INFERENCE": "C",
    "C_TECHNICAL_INTERPRETATION": "C",
    "D": "D",
    "D_UNVERIFIED_HYPOTHESIS": "D",
}

EVIDENCE_CLASSIFICATION_MEANINGS = {
    "A": "Directly verified evidence",
    "B": "Independently corroborated evidence",
    "C": "Technical inference",
    "D": "Unverified hypothesis",
}

UNIX_USER_PATH_RE = re.compile(r"/(?:Users|home)/([^/\s\"']+)")
WIN_USER_PATH_RE = re.compile(r"(?i)([A-Z]:\\Users\\)([^\\\s\"']+)")
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
BEARER_RE = re.compile(r"(?i)\b(Bearer\s+)([A-Za-z0-9._~+/=-]{8,})")
SECRET_KV_RE = re.compile(
    r"(?i)\b(token|access_token|api[_-]?key|password|secret|authorization)(\s*[:=]\s*)(?!Bearer\b)([^\s\"',;&]+)"
)
DOMAIN_USER_RE = re.compile(
    r"(?i)(?<![:\\/A-Za-z0-9_.-])(NT\s+AUTHORITY|[A-Za-z0-9_.-]+)\\([A-Za-z0-9_.-]+)(?![:\\/A-Za-z0-9_.-])"
)
PRESERVED_ACCOUNTS = {
    "nt authority\\system",
    "nt authority\\local service",
    "nt authority\\network service",
    "lab\\analyst",
    "lab\\student",
}


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def normalize_classification(category: str) -> str:
    key = str(category or "").strip().upper()
    if key not in EVIDENCE_CLASSIFICATION_MAP:
        raise ValueError(f"Invalid epistemic_category '{category}'; expected A, B, C, or D")
    return EVIDENCE_CLASSIFICATION_MAP[key]


def compute_sha256(file_path: str | Path) -> str:
    """Compute hex SHA-256 digest of an existing file."""
    path = Path(file_path)
    if not path.is_file():
        raise FileNotFoundError(f"Cannot hash missing evidence file: {path}")
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def redact_text(text: str) -> str:
    """Redact local usernames, email addresses, bearer headers, and credential-like tokens."""
    if not text:
        return text

    out = UNIX_USER_PATH_RE.sub(
        lambda m: "/Users/[REDACTED_USER]" if m.group(0).startswith("/Users/") else "/home/[REDACTED_USER]",
        text,
    )
    out = WIN_USER_PATH_RE.sub(r"\1[REDACTED_USER]", out)
    out = EMAIL_RE.sub("[REDACTED_EMAIL]", out)
    out = BEARER_RE.sub(r"\1[REDACTED_SECRET]", out)
    out = SECRET_KV_RE.sub(r"\1\2[REDACTED_SECRET]", out)

    def _replace_domain_user(match: re.Match[str]) -> str:
        full = match.group(0)
        domain = match.group(1)
        normalized_full = re.sub(r"\s+", " ", full.lower())
        if normalized_full in PRESERVED_ACCOUNTS:
            return full
        if domain.lower() in {"program files", "windows", "system32", "google", "chrome", "application", "microsoft"}:
            return full
        if ":" in full:
            return full
        return f"{domain}\\[REDACTED_USER]"

    out = DOMAIN_USER_RE.sub(_replace_domain_user, out)
    return out


def redact_data(value: Any) -> Any:
    """Recursively redact sensitive strings across nested dicts and lists."""
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, list):
        return [redact_data(item) for item in value]
    if isinstance(value, dict):
        return {k: redact_data(v) for k, v in value.items()}
    return value


@dataclass
class EvidenceItem:
    evidence_id: str
    label: str
    display_path: str
    origin: str
    epistemic_category: str
    classification_meaning: str
    collected_utc: str
    sha256: str
    size_bytes: int
    redacted: bool
    notes: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class EvidenceStore:
    schema: str = "bluemoon-sentinel-evidence-manifest-v1"
    created_utc: str = field(default_factory=utc_now_iso)
    items: list[EvidenceItem] = field(default_factory=list)

    def register_file(
        self,
        file_path: str | Path,
        origin: str,
        epistemic_category: str = "B",
        label: str | None = None,
        notes: str = "",
        base_dir: str | Path | None = None,
    ) -> EvidenceItem:
        path = Path(file_path)
        if not path.is_file():
            raise FileNotFoundError(f"Refusing to register non-existent evidence file: {path}")
        code = normalize_classification(epistemic_category)

        sha = compute_sha256(path)
        size = path.stat().st_size
        if base_dir is not None:
            try:
                rel_display = str(path.resolve().relative_to(Path(base_dir).resolve()))
            except ValueError:
                rel_display = redact_text(str(path))
        else:
            rel_display = redact_text(str(path))

        ev_item = EvidenceItem(
            evidence_id=f"EVID-{len(self.items) + 1:03d}",
            label=label or path.name,
            display_path=rel_display,
            origin=redact_text(origin),
            epistemic_category=code,
            classification_meaning=EVIDENCE_CLASSIFICATION_MEANINGS[code],
            collected_utc=utc_now_iso(),
            sha256=sha,
            size_bytes=size,
            redacted=True,
            notes=redact_text(notes),
        )
        self.items.append(ev_item)
        return ev_item

    def to_dict(self) -> dict[str, Any]:
        return redact_data(asdict(self))

    def save_manifest(self, output_path: str | Path) -> Path:
        out = Path(output_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(self.to_dict(), indent=2) + "\n", encoding="utf-8")
        return out
