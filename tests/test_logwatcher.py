"""
Test suite for LogWatcher.

Run with: pytest tests/ -v
"""

import json
import tempfile
import textwrap
from datetime import datetime, timedelta

import pytest

from logwatcher import ingest, detectors, report


# --------------------------------------------------------------------------
# ingest
# --------------------------------------------------------------------------

def test_event_from_json_line_parses_core_fields():
    line = json.dumps({
        "TimeCreated": "2026-07-03T10:15:32",
        "EventID": 4625,
        "Computer": "WIN-DC01",
        "TargetUserName": "administrator",
        "IpAddress": "203.0.113.45",
        "LogonType": 3,
        "FailureReason": "bad password",
    })
    event = ingest.Event.from_json_line(line)
    assert event.event_id == 4625
    assert event.target_user == "administrator"
    assert event.ip_address == "203.0.113.45"
    assert event.time_created == datetime(2026, 7, 3, 10, 15, 32)


def test_normalize_ip_drops_local_placeholders():
    for placeholder in ("-", "::1", "127.0.0.1"):
        line = json.dumps({"TimeCreated": "2026-07-03T10:00:00", "EventID": 4625,
                            "Computer": "WIN01", "IpAddress": placeholder})
        assert ingest.Event.from_json_line(line).ip_address is None


def test_read_batch_skips_malformed_lines(tmp_path):
    p = tmp_path / "events.jsonl"
    p.write_text(
        '{"TimeCreated": "2026-07-03T10:00:00", "EventID": 4625, "Computer": "W1"}\n'
        "not valid json\n"
        '{"TimeCreated": "2026-07-03T10:01:00", "EventID": 4740, "Computer": "W1"}\n'
    )
    events = ingest.read_batch(str(p))
    assert len(events) == 2
    assert events[0].event_id == 4625
    assert events[1].event_id == 4740


# --------------------------------------------------------------------------
# detectors — brute force
# --------------------------------------------------------------------------

def _event(event_id, minute_offset=0, ip="203.0.113.45", user="administrator", **kwargs):
    base = datetime(2026, 7, 3, 12, 0, 0)
    return ingest.Event(
        time_created=base + timedelta(seconds=minute_offset),
        event_id=event_id,
        computer="WIN-DC01",
        target_user=user,
        ip_address=ip,
        **kwargs,
    )


def test_brute_force_fires_at_threshold():
    det = detectors.BruteForceDetector(threshold=5, window_minutes=5, cooldown_minutes=15)
    alerts = []
    for i in range(5):
        alert = det.process(_event(4625, minute_offset=i * 10))
        if alert:
            alerts.append(alert)
    assert len(alerts) == 1
    assert alerts[0].kind == "brute_force"
    assert alerts[0].source_ip == "203.0.113.45"


def test_brute_force_does_not_fire_below_threshold():
    det = detectors.BruteForceDetector(threshold=5, window_minutes=5, cooldown_minutes=15)
    alerts = [det.process(_event(4625, minute_offset=i * 10)) for i in range(4)]
    assert all(a is None for a in alerts)


def test_brute_force_respects_sliding_window():
    # 3 failures now, then a long gap, then 2 more — should never hit 5
    # within the 5-minute window.
    det = detectors.BruteForceDetector(threshold=5, window_minutes=5, cooldown_minutes=0)
    alerts = []
    for i in range(3):
        alerts.append(det.process(_event(4625, minute_offset=i * 30)))
    for i in range(2):
        alerts.append(det.process(_event(4625, minute_offset=1000 + i * 30)))
    assert all(a is None for a in alerts)


def test_brute_force_cooldown_suppresses_repeat_alerts():
    det = detectors.BruteForceDetector(threshold=3, window_minutes=5, cooldown_minutes=15)
    fired = []
    for i in range(10):
        alert = det.process(_event(4625, minute_offset=i * 10))
        if alert:
            fired.append(alert)
    assert len(fired) == 1  # cooldown prevents re-firing on every subsequent failure


def test_brute_force_respects_ip_allowlist():
    det = detectors.BruteForceDetector(threshold=3, window_minutes=5,
                                        ip_allowlist={"10.0.0.5"})
    alerts = [det.process(_event(4625, minute_offset=i * 10, ip="10.0.0.5")) for i in range(10)]
    assert all(a is None for a in alerts)


# --------------------------------------------------------------------------
# detectors — lockout & privilege escalation
# --------------------------------------------------------------------------

def test_lockout_fires_immediately():
    det = detectors.AccountLockoutDetector()
    alert = det.process(_event(4740, user="jsmith"))
    assert alert is not None
    assert alert.kind == "account_lockout"
    assert alert.target_user == "jsmith"


def test_lockout_ignores_other_event_ids():
    det = detectors.AccountLockoutDetector()
    assert det.process(_event(4625)) is None


def test_privilege_escalation_ignores_allowlisted_admin():
    det = detectors.PrivilegeEscalationDetector(admin_allowlist={"administrator"})
    event = _event(4672, subject_user="administrator")
    assert det.process(event) is None


def test_privilege_escalation_fires_for_unexpected_account():
    det = detectors.PrivilegeEscalationDetector(admin_allowlist={"administrator"})
    event = _event(4672, subject_user="guest")
    alert = det.process(event)
    assert alert is not None
    assert alert.kind == "privilege_escalation"
    assert alert.severity == "critical"


def test_privilege_escalation_allowlist_is_case_insensitive():
    det = detectors.PrivilegeEscalationDetector(admin_allowlist={"Administrator"})
    event = _event(4672, subject_user="ADMINISTRATOR")
    assert det.process(event) is None


# --------------------------------------------------------------------------
# report
# --------------------------------------------------------------------------

def test_build_summary_counts_by_type():
    events = [
        _event(4625, minute_offset=0, ip="203.0.113.45"),
        _event(4625, minute_offset=1, ip="203.0.113.45"),
        _event(4740, minute_offset=2, user="jsmith"),
        _event(4672, minute_offset=3, subject_user="administrator"),
    ]
    summary = report.build_summary(events, alerts=[])
    assert summary.total_events == 4
    assert summary.failed_logons == 2
    assert summary.lockouts == 1
    assert summary.privilege_events == 1
    assert summary.top_offending_ips[0] == ("203.0.113.45", 2)


def test_build_summary_handles_empty_events():
    summary = report.build_summary([], alerts=[])
    assert summary.total_events == 0
    assert summary.top_offending_ips == []
