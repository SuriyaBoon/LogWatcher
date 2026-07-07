"""
ingest.py — Event ingestion.

LogWatcher is a PowerShell + Python hybrid: the PowerShell side
(scripts/Export-SecurityEvents.ps1) pulls records from the Windows
Security event log via Get-WinEvent and appends them as JSON Lines
(one JSON object per line) to a file. The Python side (this module)
reads that stream — either as a one-shot batch (for report generation)
or as a continuous tail (for near-real-time alerting).

Keeping the Windows-specific event collection in PowerShell and the
detection logic in Python means the detection/notification code is
fully testable on any OS, and the two halves can be developed and
demoed independently.

Event record schema (one JSON object per line), matching the fields
Export-SecurityEvents.ps1 pulls out of Get-WinEvent:

{
  "TimeCreated": "2026-07-03T10:15:32",
  "EventID": 4625,
  "Computer": "WIN-DC01",
  "TargetUserName": "administrator",
  "IpAddress": "203.0.113.45",
  "LogonType": 3,
  "FailureReason": "Unknown user name or bad password",
  "SubjectUserName": null,
  "PrivilegeList": null
}
"""

import json
import time
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Iterator, List, Optional


@dataclass
class Event:
    time_created: datetime
    event_id: int
    computer: str
    target_user: Optional[str] = None
    ip_address: Optional[str] = None
    logon_type: Optional[int] = None
    failure_reason: Optional[str] = None
    subject_user: Optional[str] = None
    privilege_list: Optional[str] = None
    raw: dict = field(default_factory=dict)

    @classmethod
    def from_json_line(cls, line: str) -> "Event":
        data = json.loads(line)
        return cls(
            time_created=_parse_time(data.get("TimeCreated")),
            event_id=int(data["EventID"]),
            computer=data.get("Computer", "unknown"),
            target_user=data.get("TargetUserName"),
            ip_address=_normalize_ip(data.get("IpAddress")),
            logon_type=data.get("LogonType"),
            failure_reason=data.get("FailureReason"),
            subject_user=data.get("SubjectUserName"),
            privilege_list=data.get("PrivilegeList"),
            raw=data,
        )


def _parse_time(value: Optional[str]) -> datetime:
    if not value:
        return datetime.now()
    # Accept both ISO-8601 with and without microseconds/timezone.
    for fmt in ("%Y-%m-%dT%H:%M:%S.%f", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%dT%H:%M:%S%z"):
        try:
            return datetime.strptime(value, fmt)
        except ValueError:
            continue
    try:
        return datetime.fromisoformat(value)
    except ValueError:
        return datetime.now()


def _normalize_ip(value: Optional[str]) -> Optional[str]:
    # Get-WinEvent reports local/loopback logons as "-" or "::1" —
    # normalize to None so they don't pollute brute-force counters.
    if not value or value in ("-", "::1", "127.0.0.1"):
        return None
    return value


def read_batch(path: str) -> List[Event]:
    """Read every event currently in the JSONL file (report / replay mode)."""
    events = []
    with open(path, "r") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                events.append(Event.from_json_line(line))
            except (json.JSONDecodeError, KeyError, ValueError):
                continue
    return events


def tail_events(path: str, poll_interval: float = 2.0) -> Iterator[Event]:
    """
    Continuously yield new events appended to the JSONL file, like `tail -f`.
    Intended for the near-real-time watch mode. Starts at the end of the
    file so a fresh run doesn't replay historical events as new alerts.
    """
    p = Path(path)
    p.touch(exist_ok=True)

    with open(path, "r") as f:
        f.seek(0, 2)  # seek to end
        while True:
            line = f.readline()
            if not line:
                time.sleep(poll_interval)
                continue
            line = line.strip()
            if not line:
                continue
            try:
                yield Event.from_json_line(line)
            except (json.JSONDecodeError, KeyError, ValueError):
                continue
