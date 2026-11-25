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
import os
import re
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator, List, Optional


@dataclass
class Event:
    """A single ingested event.

    ``time_created`` is always timezone-aware UTC (see :func:`_parse_time`),
    so events from different sources are directly comparable.
    """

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
    """Parse a ``TimeCreated`` value into a timezone-aware UTC datetime.

    Windows PowerShell writes ``DateTime.ToString("o")`` values with seven
    fractional digits and a UTC offset, e.g.
    ``2026-07-03T10:15:32.1234567+07:00``.  ``datetime.fromisoformat``
    only tolerates more than six fractional digits from Python 3.11, so the
    fraction is truncated first.  Values without an offset are interpreted
    as UTC.

    A malformed timestamp raises ``ValueError`` instead of silently
    becoming the current time — callers skip the bad record rather than
    invent data.
    """
    if not value or not isinstance(value, str):
        raise ValueError(f"invalid TimeCreated: {value!r}")

    text = value.strip()
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"

    # Truncate >6 fractional digits, keeping any timezone suffix intact.
    text = re.sub(r"\.(\d{7,})", lambda m: "." + m.group(1)[:6], text, count=1)

    try:
        parsed = datetime.fromisoformat(text)
    except ValueError as exc:
        raise ValueError(f"invalid TimeCreated: {value!r}") from exc

    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _normalize_ip(value: Optional[str]) -> Optional[str]:
    # Get-WinEvent reports local/loopback logons as "-" or "::1" —
    # normalize to None so they don't pollute brute-force counters.
    if not value or value in ("-", "::1", "127.0.0.1"):
        return None
    return value


def read_batch(path: str) -> List[Event]:
    """Read every event currently in the JSONL file (report / replay mode)."""
    events = []
    with open(path, "r", encoding="utf-8-sig", errors="replace") as f:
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

    Handles:
    - Partial lines (buffers until newline arrives)
    - File rotation/replacement (detects inode change)
    - File truncation (detects size <= offset after baseline established)
    """
    p = Path(path)
    p.touch(exist_ok=True)

    partial = ""
    offset = 0
    file_id = None
    baseline = False  # True after first seek-to-end

    while True:
        try:
            st = p.stat()
        except OSError:
            time.sleep(poll_interval)
            continue

        current_id = (st.st_dev, st.st_ino)
        if file_id is None:
            # First open: seek to end
            file_id = current_id
            offset = st.st_size
            baseline = True
        elif current_id != file_id or (baseline and st.st_size < offset):
            # File rotated (new inode) or truncated (size decreased after baseline)
            file_id = current_id
            offset = 0
            partial = ""

        if st.st_size < offset:
            time.sleep(poll_interval)
            continue

        with open(path, "r", encoding="utf-8-sig", errors="replace") as f:
            f.seek(offset)
            chunk = f.read()
            offset = f.tell()

        if not chunk:
            time.sleep(poll_interval)
            continue

        data = partial + chunk
        lines = data.split("\n")
        partial = lines[-1]
        for line in lines[:-1]:
            line = line.strip()
            if not line:
                continue
            try:
                yield Event.from_json_line(line)
            except (json.JSONDecodeError, KeyError, ValueError):
                continue

        if not chunk.endswith("\n"):
            time.sleep(poll_interval)
