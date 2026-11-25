# LogWatcher - Windows Event Log Anomaly Detector

A PowerShell + Python hybrid tool that ingests Windows Security Event
Logs and detects brute-force logon attempts, account lockouts, and
unexpected privilege-escalation events in near-real-time - mirroring
the daily workflow of a Tier-1 SOC analyst.

## Why this split

- **PowerShell** does the Windows-specific work: pulling events out of
  the Security log via `Get-WinEvent` and exporting the fields that
  matter as JSON Lines.
- **Python** does the detection, alerting, and reporting logic -
  entirely OS-agnostic and fully unit-testable without needing a live
  Windows box or a Domain Controller to develop against.

This also means the detection engine can be replayed against any
historical export for testing, tuning thresholds, or demoing without
touching production infrastructure.

## Features

- **Brute-force detection (Event 4625)** - sliding-window counter per
  source IP (falls back to username for local console logons). Fires
  once failures cross a configurable threshold within a configurable
  window, then enters a cooldown so an ongoing attack doesn't spam
  duplicate alerts on every subsequent failure.
- **Account lockout detection (Event 4740)** - fires immediately;
  every lockout is inherently worth a look.
- **Privilege escalation detection (Event 4672)** - flags accounts
  receiving elevated-privilege logons that are *not* on a configured
  admin/service-account allowlist.
- **IP allowlisting** - suppress brute-force noise from known
  vulnerability scanners, jump boxes, etc.
- **Multi-channel notification** - Slack webhook and/or SMTP email,
  both optional and independently configured. A flaky mail server
  won't take down log monitoring - delivery failures are logged, not
  fatal.
- **Two run modes**:
  - `watch` - tails the event export live and alerts as things happen.
  - `report` - batch-processes a period's worth of events into a
    daily summary (top offending IPs, most-targeted accounts, lockout
    frequency).
- **One-click installer** - `Install-LogWatcher.ps1` registers
  Scheduled Tasks for both the exporter and the watcher, so the whole
  pipeline survives reboots with no manual babysitting.

## Installation

```bash
git clone https://github.com/SuriyaBoon/logwatcher.git
cd logwatcher
pip install -e .
cp config.example.json config.json   # then edit thresholds / webhook / SMTP
```

No third-party Python dependencies required - built entirely on the
standard library (`smtplib`, `urllib`, `collections.deque` for the
sliding window). `pytest` is only needed to run the test suite.

On Windows, PowerShell is the natural shell:

```powershell
git clone https://github.com/SuriyaBoon/logwatcher.git
cd logwatcher
pip install -e .
Copy-Item config.example.json config.json   # then edit thresholds / webhook / SMTP
```

## Usage

### Report mode (batch / end-of-day summary)

```bash
logwatcher report --events events.jsonl --config config.json -o summary.json
```

```text
============================================================
LogWatcher Daily Summary
Period: 2026-07-03T02:14:01 -> 2026-07-03T19:22:16
============================================================
Total events processed : 20
Failed logons (4625)   : 17
Account lockouts (4740): 1
Privilege events (4672): 2
Alerts fired           : 3

Top offending source IPs:
  203.0.113.45         7 failed logon(s)
  10.0.0.5             6 failed logon(s)   <- allowlisted, no alert fired
  ...
```

### Watch mode (near-real-time alerting)

```bash
logwatcher watch --events events.jsonl --config config.json --alert-log alerts.jsonl
```

Tails the JSONL export as PowerShell appends new events to it and
fires alerts through Slack/email the moment a pattern crosses its
threshold.

### On Windows: full pipeline

```powershell
# One-time setup (run as Administrator) - registers scheduled tasks
# for both the exporter and the watcher.
.\scripts\Install-LogWatcher.ps1 -InstallDir C:\LogWatcher

# Optional: point at a specific interpreter and source checkout.
.\scripts\Install-LogWatcher.ps1 -InstallDir C:\LogWatcher `
    -PythonPath "C:\Python312\python.exe" -SourceRoot "C:\src\logwatcher"

# Or run the exporter manually / on a schedule of your choosing:
.\scripts\Export-SecurityEvents.ps1 -OutputPath C:\LogWatcher\events.jsonl
```

The installer copies the `logwatcher` package files into
`C:\LogWatcher\logwatcher\` (no `pip install` against the source tree, so
the checkout stays clean), seeds `C:\LogWatcher\config.json` from
`config.example.json` **only if it does not already exist**, resolves the
Python interpreter to an absolute path so the `SYSTEM` account does not
depend on a user `PATH`, and verifies that `logwatcher.cli` imports before
registering any Scheduled Task. The watcher task runs Python with `-B`
so no `__pycache__` is written into the install directory.

`Export-SecurityEvents.ps1` uses a bookmark file so repeated runs only
export new events - safe to schedule every minute via Task Scheduler.

## Configuration

`config.json`:

```jsonc
{
  "detection": {
    "brute_force_threshold": 5,
    "brute_force_window_minutes": 5,
    "brute_force_cooldown_minutes": 15,
    "ip_allowlist": ["10.0.0.5"],
    "admin_allowlist": ["administrator", "svc-backup"]
  },
  "notifications": {
    "slack_webhook_url": "https://hooks.slack.com/services/...",
    "email": {
      "enabled": false,
      "smtp_host": "smtp.gmail.com",
      "smtp_port": 587,
      "username": "alerts@example.com",
      "password": "app-password-here",
      "from_addr": "alerts@example.com",
      "to_addrs": ["soc-team@example.com"]
    }
  }
}
```

## Try it without a Windows box

`sample_data/sample_events.jsonl` contains a synthetic day of events -
a brute-force attack, an account lockout, an unexpected privilege
escalation, and an allowlisted service account generating false-
positive-looking noise that correctly gets suppressed:

```bash
logwatcher report --events sample_data/sample_events.jsonl --config config.example.json
```

## Project structure

```
logwatcher/
|-- logwatcher/
|   |-- cli.py            # argparse entrypoint - watch & report subcommands
|   |-- ingest.py          # JSONL event parsing + file tailing
|   |-- detectors.py         # brute-force / lockout / privilege-escalation logic
|   |-- notifier.py            # Slack webhook + SMTP email
|   `-- report.py                # daily summary aggregation
|-- scripts/
|   |-- Export-SecurityEvents.ps1  # Get-WinEvent -> JSONL, bookmark-based
|   `-- Install-LogWatcher.ps1      # registers Scheduled Tasks
|-- sample_data/
|   `-- sample_events.jsonl           # synthetic demo dataset
|-- tests/
|   `-- test_logwatcher.py              # pytest suite (15 tests)
|-- config.example.json
|-- requirements.txt
`-- setup.py
```

## Testing

```bash
pip install pytest
pytest tests/ -v
```

All 15 tests run on plain Python with no Windows dependency - sliding-
window brute-force logic, cooldown behavior, IP allowlisting, lockout
and privilege-escalation detection, and report aggregation are all
covered against synthetic events.

## Author

Suriya Boonsanong - [github.com/SuriyaBoon](https://github.com/SuriyaBoon)
