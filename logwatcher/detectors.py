"""
detectors.py — Anomaly detection logic.

Three detectors, each mapped to a specific Windows Security event ID:

  * BruteForceDetector        (Event 4625 — failed logon)
      Sliding-window counter per source IP (falls back to username if
      no IP is present, e.g. local console logons). Fires once the
      failure count within the window crosses `threshold`, then enters
      a cooldown so a single ongoing attack doesn't spam duplicate
      alerts every subsequent failure.

  * AccountLockoutDetector     (Event 4740 — account lockout)
      Every lockout is inherently significant — fires immediately,
      no threshold needed.

  * PrivilegeEscalationDetector (Event 4672 — special privileges assigned)
      Flags accounts that received elevated-privilege logons but are
      *not* on the configured admin allowlist. A known service account
      or sysadmin getting 4672 is expected noise; anyone else getting
      it is worth a look.

Supports an IP allowlist (e.g. internal vulnerability scanners, known
jump boxes) to reduce false positives on the brute-force detector.
"""

from collections import defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Deque, Dict, List, Optional, Set

from .ingest import Event

EVENT_FAILED_LOGON = 4625
EVENT_ACCOUNT_LOCKOUT = 4740
EVENT_PRIVILEGE_ASSIGNED = 4672


@dataclass
class Alert:
    kind: str            # "brute_force", "account_lockout", "privilege_escalation"
    severity: str         # "low", "medium", "high", "critical"
    message: str
    timestamp: datetime
    source_ip: Optional[str] = None
    target_user: Optional[str] = None
    computer: Optional[str] = None
    event_id: int = 0

    def to_dict(self) -> dict:
        return {
            "kind": self.kind,
            "severity": self.severity,
            "message": self.message,
            "timestamp": self.timestamp.isoformat(),
            "source_ip": self.source_ip,
            "target_user": self.target_user,
            "computer": self.computer,
            "event_id": self.event_id,
        }


class BruteForceDetector:
    def __init__(self, threshold: int = 5, window_minutes: int = 5,
                 cooldown_minutes: int = 15, ip_allowlist: Optional[Set[str]] = None):
        self.threshold = threshold
        self.window = timedelta(minutes=window_minutes)
        self.cooldown = timedelta(minutes=cooldown_minutes)
        self.ip_allowlist = ip_allowlist or set()
        self._history: Dict[str, Deque[datetime]] = defaultdict(deque)
        self._last_alert: Dict[str, datetime] = {}

    def process(self, event: Event) -> Optional[Alert]:
        if event.event_id != EVENT_FAILED_LOGON:
            return None

        key = event.ip_address or event.target_user or "unknown"
        if event.ip_address and event.ip_address in self.ip_allowlist:
            return None

        history = self._history[key]
        history.append(event.time_created)

        # Drop entries outside the sliding window.
        cutoff = event.time_created - self.window
        while history and history[0] < cutoff:
            history.popleft()

        if len(history) < self.threshold:
            return None

        last_alert = self._last_alert.get(key)
        if last_alert and event.time_created - last_alert < self.cooldown:
            return None  # still in cooldown for this source — don't spam

        self._last_alert[key] = event.time_created
        return Alert(
            kind="brute_force",
            severity="high",
            message=(f"{len(history)} failed logons from "
                     f"{event.ip_address or 'source ' + key} "
                     f"within {self.window.seconds // 60} min "
                     f"(target user: {event.target_user or 'varied'})"),
            timestamp=event.time_created,
            source_ip=event.ip_address,
            target_user=event.target_user,
            computer=event.computer,
            event_id=event.event_id,
        )


class AccountLockoutDetector:
    def process(self, event: Event) -> Optional[Alert]:
        if event.event_id != EVENT_ACCOUNT_LOCKOUT:
            return None
        return Alert(
            kind="account_lockout",
            severity="medium",
            message=f"Account '{event.target_user}' was locked out on {event.computer}",
            timestamp=event.time_created,
            target_user=event.target_user,
            computer=event.computer,
            event_id=event.event_id,
        )


class PrivilegeEscalationDetector:
    def __init__(self, admin_allowlist: Optional[Set[str]] = None):
        # Usernames expected to routinely receive elevated-privilege
        # logons (domain admins, service accounts, etc). Case-insensitive.
        self.admin_allowlist = {u.lower() for u in (admin_allowlist or set())}

    def process(self, event: Event) -> Optional[Alert]:
        if event.event_id != EVENT_PRIVILEGE_ASSIGNED:
            return None

        # Ignore events with missing, empty, or placeholder SubjectUserName
        subject = (event.subject_user or "").strip()
        if not subject or subject == "-":
            return None

        user = subject.lower()
        if user in self.admin_allowlist:
            return None  # expected — known admin/service account

        return Alert(
            kind="privilege_escalation",
            severity="critical",
            message=(f"Unexpected elevated-privilege logon by "
                     f"'{event.subject_user}' on {event.computer} "
                     f"(privileges: {event.privilege_list or 'unspecified'})"),
            timestamp=event.time_created,
            target_user=event.subject_user,
            computer=event.computer,
            event_id=event.event_id,
        )


class DetectionEngine:
    """Runs every event through all configured detectors."""

    def __init__(self, brute_force: BruteForceDetector,
                 lockout: AccountLockoutDetector,
                 privilege: PrivilegeEscalationDetector):
        self.detectors = [brute_force, lockout, privilege]

    @classmethod
    def with_defaults(cls, threshold: int = 5, window_minutes: int = 5,
                       cooldown_minutes: int = 15,
                       ip_allowlist: Optional[List[str]] = None,
                       admin_allowlist: Optional[List[str]] = None) -> "DetectionEngine":
        return cls(
            brute_force=BruteForceDetector(
                threshold=threshold, window_minutes=window_minutes,
                cooldown_minutes=cooldown_minutes,
                ip_allowlist=set(ip_allowlist or []),
            ),
            lockout=AccountLockoutDetector(),
            privilege=PrivilegeEscalationDetector(admin_allowlist=set(admin_allowlist or [])),
        )

    def process(self, event: Event) -> List[Alert]:
        alerts = []
        for detector in self.detectors:
            alert = detector.process(event)
            if alert:
                alerts.append(alert)
        return alerts
