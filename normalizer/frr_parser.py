from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import re


_FRR_LINE_RE = re.compile(
    r"^(?P<ts>\d{4}/\d{2}/\d{2}\s+\d{2}:\d{2}:\d{2}\.\d+)\s+"
    r"(?P<severity>[a-zA-Z]+):\s+"
    r"(?P<facility>[A-Za-z0-9_.-]+):\s+"
    r"(?:\[(?P<xref>[A-Z0-9]{5}-[A-Z0-9]{5})\]\s+)?"
    r"(?P<message>.*)$"
)
_IFACE_RE = re.compile(r"\bon\s+(eth\d+)(?:[:\s]|$)|\binterface\s+(eth\d+)\b")
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_HEX_RE = re.compile(r"\b0x[0-9a-fA-F]+\b|\bseqnum:[0-9a-fA-F]+\b")
_NUM_RE = re.compile(r"\b\d+\b")

_SEVERITY_MAP = {
    "emergencies": "emergency",
    "emergency": "emergency",
    "alerts": "alert",
    "alert": "alert",
    "critical": "critical",
    "errors": "error",
    "error": "error",
    "warnings": "warning",
    "warning": "warning",
    "notifications": "notice",
    "notification": "notice",
    "notice": "notice",
    "informational": "info",
    "info": "info",
    "debugging": "debug",
    "debug": "debug",
}


@dataclass(frozen=True)
class ParsedEvent:
    observed_at: datetime
    severity: str
    facility: str
    template_id: str
    message: str
    interface_name: str | None


def _mask_message(message: str) -> str:
    masked = _IPV4_RE.sub("<IP>", message)
    masked = _HEX_RE.sub("<HEX>", masked)
    masked = _NUM_RE.sub("<NUM>", masked)
    return masked


def _fallback_template_id(facility: str, message: str) -> str:
    digest = hashlib.sha1(f"{facility}|{_mask_message(message)}".encode("utf-8")).hexdigest()[:10]
    return f"GEN-{digest.upper()}"


def parse_frr_line(line: str) -> ParsedEvent | None:
    raw = line.strip()
    if not raw:
        return None
    match = _FRR_LINE_RE.match(raw)
    if not match:
        return None

    ts_raw = match.group("ts")
    observed_at = datetime.strptime(ts_raw, "%Y/%m/%d %H:%M:%S.%f").replace(tzinfo=timezone.utc)
    sev_raw = match.group("severity").lower()
    severity = _SEVERITY_MAP.get(sev_raw, sev_raw)
    facility = match.group("facility").upper()
    message = match.group("message").strip()
    xref = match.group("xref")
    template_id = f"FRR-{xref}" if xref else _fallback_template_id(facility, message)

    if_match = _IFACE_RE.search(message)
    interface_name = (if_match.group(1) or if_match.group(2)) if if_match else None

    return ParsedEvent(
        observed_at=observed_at,
        severity=severity,
        facility=facility,
        template_id=template_id,
        message=message,
        interface_name=interface_name,
    )
