"""
report.py — Daily/periodic summary report generation.

Aggregates a batch of ingested events into the kind of end-of-day
rollup a Tier-1 SOC analyst would produce by hand: top offending
source IPs, failed-login volume over time, and lockout frequency per
account.
"""

import json
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Dict, List

from .detectors import (
    Alert, EVENT_FAILED_LOGON, EVENT_ACCOUNT_LOCKOUT, EVENT_PRIVILEGE_ASSIGNED,
)
from .ingest import Event


@dataclass
class SummaryReport:
    period_start: datetime
    period_end: datetime
    total_events: int
    failed_logons: int
    lockouts: int
    privilege_events: int
    top_offending_ips: List[tuple]      # [(ip, count), ...]
    top_targeted_users: List[tuple]     # [(user, count), ...]
    lockout_accounts: List[tuple]        # [(user, count), ...]
    alerts_fired: int

    def to_dict(self) -> dict:
        return {
            "period_start": self.period_start.isoformat(),
            "period_end": self.period_end.isoformat(),
            "total_events": self.total_events,
            "failed_logons": self.failed_logons,
            "lockouts": self.lockouts,
            "privilege_events": self.privilege_events,
            "top_offending_ips": self.top_offending_ips,
            "top_targeted_users": self.top_targeted_users,
            "lockout_accounts": self.lockout_accounts,
            "alerts_fired": self.alerts_fired,
        }

    def to_text(self) -> str:
        lines = [
            "=" * 60,
            "LogWatcher Daily Summary",
            f"Period: {self.period_start.isoformat()} → {self.period_end.isoformat()}",
            "=" * 60,
            f"Total events processed : {self.total_events}",
            f"Failed logons (4625)   : {self.failed_logons}",
            f"Account lockouts (4740): {self.lockouts}",
            f"Privilege events (4672): {self.privilege_events}",
            f"Alerts fired           : {self.alerts_fired}",
            "",
            "Top offending source IPs:",
        ]
        if self.top_offending_ips:
            for ip, count in self.top_offending_ips:
                lines.append(f"  {ip:<20} {count} failed logon(s)")
        else:
            lines.append("  (none)")

        lines.append("")
        lines.append("Most targeted accounts:")
        if self.top_targeted_users:
            for user, count in self.top_targeted_users:
                lines.append(f"  {user:<20} {count} attempt(s)")
        else:
            lines.append("  (none)")

        lines.append("")
        lines.append("Lockout frequency by account:")
        if self.lockout_accounts:
            for user, count in self.lockout_accounts:
                lines.append(f"  {user:<20} {count} lockout(s)")
        else:
            lines.append("  (none)")

        return "\n".join(lines)


def build_summary(events: List[Event], alerts: List[Alert], top_n: int = 10) -> SummaryReport:
    if not events:
        now = datetime.now(timezone.utc)
        return SummaryReport(now, now, 0, 0, 0, 0, [], [], [], len(alerts))

    times = [e.time_created for e in events]
    ip_counter = Counter()
    user_counter = Counter()
    lockout_counter = Counter()
    failed_logons = 0
    lockouts = 0
    privilege_events = 0

    for e in events:
        if e.event_id == EVENT_FAILED_LOGON:
            failed_logons += 1
            if e.ip_address:
                ip_counter[e.ip_address] += 1
            if e.target_user:
                user_counter[e.target_user] += 1
        elif e.event_id == EVENT_ACCOUNT_LOCKOUT:
            lockouts += 1
            if e.target_user:
                lockout_counter[e.target_user] += 1
        elif e.event_id == EVENT_PRIVILEGE_ASSIGNED:
            privilege_events += 1

    return SummaryReport(
        period_start=min(times),
        period_end=max(times),
        total_events=len(events),
        failed_logons=failed_logons,
        lockouts=lockouts,
        privilege_events=privilege_events,
        top_offending_ips=ip_counter.most_common(top_n),
        top_targeted_users=user_counter.most_common(top_n),
        lockout_accounts=lockout_counter.most_common(top_n),
        alerts_fired=len(alerts),
    )


def write_json(report: SummaryReport, path: str) -> None:
    with open(path, "w") as f:
        json.dump(report.to_dict(), f, indent=2)
