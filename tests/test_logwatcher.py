"""
Test suite for LogWatcher.

Run with: pytest tests/ -v
"""

import json
import tempfile
import textwrap
import time
from datetime import datetime, timedelta, timezone

import pytest

from logwatcher import cli, ingest, detectors, report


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
    assert event.time_created == datetime(2026, 7, 3, 10, 15, 32, tzinfo=timezone.utc)
    assert event.time_created.tzinfo is not None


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
# ingest — timestamps (always timezone-aware UTC)
# --------------------------------------------------------------------------

def test_parse_time_handles_dotnet_seven_digit_fraction_with_offset():
    # PowerShell's DateTime.ToString("o") emits 7 fractional digits + offset.
    event = ingest.Event.from_json_line(json.dumps({
        "TimeCreated": "2026-07-03T10:15:32.1234567+07:00",
        "EventID": 4625,
        "Computer": "WIN-DC01",
    }))
    assert event.time_created == datetime(2026, 7, 3, 3, 15, 32, 123456, tzinfo=timezone.utc)
    assert event.time_created.tzinfo is not None


def test_parse_time_treats_naive_values_as_utc():
    event = ingest.Event.from_json_line(json.dumps({
        "TimeCreated": "2026-07-03T02:14:01",
        "EventID": 4625,
        "Computer": "WIN-DC01",
    }))
    assert event.time_created == datetime(2026, 7, 3, 2, 14, 1, tzinfo=timezone.utc)
    assert event.time_created.tzinfo is timezone.utc


def test_invalid_timestamp_raises_value_error():
    for bad in (None, "", "not-a-time"):
        line = json.dumps({"TimeCreated": bad, "EventID": 4625, "Computer": "W1"})
        with pytest.raises(ValueError):
            ingest.Event.from_json_line(line)


def test_read_batch_skips_events_with_invalid_timestamps(tmp_path):
    p = tmp_path / "events.jsonl"
    p.write_text(
        '{"TimeCreated": "not-a-time", "EventID": 4625, "Computer": "W1"}\n'
        '{"EventID": 4625, "Computer": "W1"}\n'
        '{"TimeCreated": "2026-07-03T10:01:00", "EventID": 4740, "Computer": "W1"}\n'
    )
    events = ingest.read_batch(str(p))
    assert [e.event_id for e in events] == [4740]
    assert events[0].time_created.tzinfo is not None


# --------------------------------------------------------------------------
# ingest — encoding / BOM / unicode
# --------------------------------------------------------------------------

def test_read_batch_consumes_utf8_bom_and_keeps_first_line(tmp_path):
    # PowerShell 5.1 Out-File -Encoding utf8 writes a UTF-8 BOM (EF BB BF).
    p = tmp_path / "events.jsonl"
    data = (
        '{"TimeCreated": "2026-07-03T10:00:00", "EventID": 4625,'
        ' "Computer": "W1", "IpAddress": "203.0.113.45"}\n'
        '{"TimeCreated": "2026-07-03T10:01:00", "EventID": 4740, "Computer": "W1"}\n'
    )
    p.write_text(data, encoding="utf-8-sig")
    events = ingest.read_batch(str(p))
    assert len(events) == 2
    assert events[0].event_id == 4625
    assert events[0].ip_address == "203.0.113.45"
    assert events[1].event_id == 4740


def test_read_batch_round_trips_thai_username(tmp_path):
    p = tmp_path / "events.jsonl"
    p.write_text(
        '{"TimeCreated": "2026-07-03T10:00:00", "EventID": 4625, "Computer": "W1",'
        ' "TargetUserName": "สมชาย", "IpAddress": "203.0.113.45"}\n',
        encoding="utf-8",
    )
    events = ingest.read_batch(str(p))
    assert len(events) == 1
    assert events[0].target_user == "สมชาย"


def test_load_config_reads_utf8_bom_config(tmp_path):
    cfg = tmp_path / "config.json"
    cfg.write_text('{"detection": {"brute_force_threshold": 3}}\n', encoding="utf-8-sig")
    config = cli.load_config(str(cfg))
    assert config == {"detection": {"brute_force_threshold": 3}}


def test_mixed_offset_events_do_not_break_engine_or_summary(tmp_path):
    p = tmp_path / "events.jsonl"
    p.write_text(
        '{"TimeCreated": "2026-07-03T10:00:00+07:00", "EventID": 4625,'
        ' "Computer": "W1", "IpAddress": "203.0.113.45"}\n'
        '{"TimeCreated": "2026-07-03T02:59:00", "EventID": 4625,'
        ' "Computer": "W1", "IpAddress": "203.0.113.45"}\n'
        '{"TimeCreated": "2026-07-03T02:59:30+00:00", "EventID": 4740,'
        ' "Computer": "W1", "TargetUserName": "jsmith"}\n'
    )
    events = ingest.read_batch(str(p))
    assert len(events) == 3
    assert all(e.time_created.tzinfo is not None for e in events)

    engine = detectors.DetectionEngine.with_defaults(threshold=2)
    alerts = []
    for event in events:
        alerts.extend(engine.process(event))

    summary = report.build_summary(events, alerts)
    assert summary.total_events == 3
    assert summary.failed_logons == 2
    assert summary.lockouts == 1
    # one brute-force alert (2 failures inside the window) + one lockout alert
    assert summary.alerts_fired == 2
    assert sorted(a.kind for a in alerts) == ["account_lockout", "brute_force"]
    assert summary.period_start.tzinfo is not None
    assert summary.period_end >= summary.period_start


# --------------------------------------------------------------------------
# detectors — brute force
# --------------------------------------------------------------------------

def _event(event_id, minute_offset=0, ip="203.0.113.45", user="administrator", **kwargs):
    base = datetime(2026, 7, 3, 12, 0, 0, tzinfo=timezone.utc)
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
# detectors — privilege escalation edge cases (T-06)
# --------------------------------------------------------------------------

def test_privilege_escalation_ignores_missing_subject_user():
    det = detectors.PrivilegeEscalationDetector(admin_allowlist=set())
    event = _event(4672, subject_user=None)
    assert det.process(event) is None


def test_privilege_escalation_ignores_empty_subject_user():
    det = detectors.PrivilegeEscalationDetector(admin_allowlist=set())
    event = _event(4672, subject_user="")
    assert det.process(event) is None


def test_privilege_escalation_ignores_placeholder_dash_subject_user():
    det = detectors.PrivilegeEscalationDetector(admin_allowlist=set())
    event = _event(4672, subject_user="-")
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


# --------------------------------------------------------------------------
# cli — config loading & flag shadowing
# --------------------------------------------------------------------------

def test_config_resolved_before_and_after_subcommand():
    parser = cli.build_parser()
    # --config before subcommand must survive subparser defaults
    args = parser.parse_args(["--config", "C:/cfg.json", "watch", "--events", "e.jsonl"])
    assert args.config == "C:/cfg.json"
    # --config after subcommand must also win
    args = parser.parse_args(["watch", "--config", "C:/cfg2.json", "--events", "e.jsonl"])
    assert args.config == "C:/cfg2.json"
    # neither supplied -> default "config.json"
    args = parser.parse_args(["watch", "--events", "e.jsonl"])
    assert args.config == "config.json"


def test_missing_config_warns_and_uses_defaults(tmp_path, caplog):
    cfg = tmp_path / "missing.json"
    assert cli.load_config(str(cfg)) == {}
    assert "Config file not found" in caplog.text


def test_invalid_config_exits_code_2(tmp_path):
    cfg = tmp_path / "config.json"
    cfg.write_text("{not valid json", encoding="utf-8")
    events = tmp_path / "events.jsonl"
    events.write_text("")
    with pytest.raises(SystemExit) as exc_info:
        cli.main(["--config", str(cfg), "report", "--events", str(events)])
    assert exc_info.value.code == 2


def test_alert_log_parent_directory_created(tmp_path, monkeypatch):
    alert_log = tmp_path / "nested" / "dir" / "alerts.jsonl"
    events_file = tmp_path / "events.jsonl"
    events_file.write_text("")

    def fake_tail(path, poll_interval=2.0):
        raise KeyboardInterrupt()

    monkeypatch.setattr(ingest, "tail_events", fake_tail)
    rc = cli.main(["watch", "--events", str(events_file), "--alert-log", str(alert_log)])
    assert rc == 0
    assert alert_log.parent.exists()


# --------------------------------------------------------------------------
# ingest — tail_events buffering & rotation
# --------------------------------------------------------------------------

def test_tail_events_buffers_partial_line(tmp_path):
    """Half-written line should be buffered and only yielded once complete."""
    import threading
    import time
    
    p = tmp_path / "events.jsonl"
    p.write_text("")
    
    events_collected = []
    done = threading.Event()
    
    def consumer():
        try:
            for event in ingest.tail_events(str(p), poll_interval=0.01):
                events_collected.append(event)
                if len(events_collected) >= 1:
                    break
        except Exception:
            pass
        finally:
            done.set()
    
    t = threading.Thread(target=consumer, daemon=True)
    t.start()
    
    # Wait for tailer to start and seek to end
    time.sleep(0.05)
    
    # Write a partial line (no newline)
    p.write_text('{"TimeCreated": "2026-07-03T10:00:00", "EventID": 4625, "Computer": "W1"', encoding="utf-8")
    time.sleep(0.05)
    
    # Now complete the line
    p.write_text('{"TimeCreated": "2026-07-03T10:00:00", "EventID": 4625, "Computer": "W1"}\n', encoding="utf-8")
    
    # Wait for consumer to collect
    assert done.wait(timeout=2.0), "tail_events did not yield event in time"
    assert len(events_collected) == 1
    assert events_collected[0].event_id == 4625


def test_tail_events_handles_truncation(tmp_path):
    """If file is truncated (size decreases), should resume from beginning of new content."""
    import threading
    import time
    
    p = tmp_path / "events.jsonl"
    # Write initial events (longer line)
    p.write_text(
        '{"TimeCreated": "2026-07-03T10:00:00", "EventID": 4625, "Computer": "W1", "ExtraField": "this_is_a_longer_line_to_ensure_size_decrease"}\n',
        encoding="utf-8",
    )
    
    events_collected = []
    done = threading.Event()
    
    def consumer():
        try:
            for event in ingest.tail_events(str(p), poll_interval=0.01):
                events_collected.append(event)
                if len(events_collected) >= 1:
                    break
        except Exception:
            pass
        finally:
            done.set()
    
    t = threading.Thread(target=consumer, daemon=True)
    t.start()
    
    # Wait for tailer to start and seek to end
    time.sleep(0.05)
    
    # Truncate to smaller file (simulating copytruncate pattern)
    p.write_text(
        '{"TimeCreated": "2026-07-03T10:01:00", "EventID": 4740, "Computer": "W1"}\n',
        encoding="utf-8",
    )
    
    assert done.wait(timeout=2.0), "tail_events did not yield event after truncation"
    assert len(events_collected) == 1
    assert events_collected[0].event_id == 4740


def test_tail_events_handles_replacement(tmp_path):
    """If file is replaced (new inode), should read new content from start."""
    import threading
    import time
    
    p = tmp_path / "events.jsonl"
    p.write_text(
        '{"TimeCreated": "2026-07-03T10:00:00", "EventID": 4625, "Computer": "W1"}\n',
        encoding="utf-8",
    )
    
    events_collected = []
    done = threading.Event()
    
    def consumer():
        try:
            for event in ingest.tail_events(str(p), poll_interval=0.01):
                events_collected.append(event)
                if len(events_collected) >= 1:
                    break
        except Exception:
            pass
        finally:
            done.set()
    
    t = threading.Thread(target=consumer, daemon=True)
    t.start()
    
    # Wait for tailer to start and seek to end
    time.sleep(0.05)
    
    # Replace file (simulating logrotate with copytruncate or new file)
    p.unlink()
    p.write_text(
        '{"TimeCreated": "2026-07-03T10:01:00", "EventID": 4740, "Computer": "W1"}\n',
        encoding="utf-8",
    )
    
    assert done.wait(timeout=2.0), "tail_events did not yield event after replacement"
    assert len(events_collected) == 1
    assert events_collected[0].event_id == 4740
