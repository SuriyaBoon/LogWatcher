"""
cli.py — LogWatcher command-line entrypoint.

Two modes:

  watch  — tails the JSONL event export in near-real-time, runs each
           new event through the detection engine, and fires alerts
           through the configured notification channels as they happen.

  report — reads a batch of events (a full day's export, typically)
           and produces a summary report (top offending IPs, failed
           login trends, lockout frequency) as text and/or JSON.

Config (thresholds, allowlists, notification channels) lives in a
JSON file — see config.example.json.

Examples:
  # Near-real-time watch, alerting to Slack + console
  python -m logwatcher.cli watch --events events.jsonl --config config.json

  # End-of-day summary report
  python -m logwatcher.cli report --events events_2026-07-03.jsonl \
      --config config.json -o summary.json
"""

import argparse
import json
import logging
import sys
from pathlib import Path

from . import ingest, detectors, notifier, report as report_mod

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("logwatcher")


def load_config(path: str) -> dict:
    """Load a JSON config file.

    Missing file -> returns ``{}`` after logging a warning (defaults apply,
    no notification channels). Invalid JSON or unreadable file -> raises
    ``SystemExit(2)`` with a clear message on stderr so a broken config
    never silently degrades monitoring.
    """
    if not path or not Path(path).exists():
        logger.warning(
            "Config file not found: %s — running with defaults (no "
            "notification channels).",
            path,
        )
        return {}
    try:
        with open(path, encoding="utf-8-sig") as f:
            return json.load(f)
    except (OSError, json.JSONDecodeError) as exc:
        print(
            f"[!] Error reading config file {path}: {exc}",
            file=sys.stderr,
        )
        raise SystemExit(2)


def build_engine(config: dict) -> detectors.DetectionEngine:
    det_cfg = config.get("detection", {})
    return detectors.DetectionEngine.with_defaults(
        threshold=det_cfg.get("brute_force_threshold", 5),
        window_minutes=det_cfg.get("brute_force_window_minutes", 5),
        cooldown_minutes=det_cfg.get("brute_force_cooldown_minutes", 15),
        ip_allowlist=det_cfg.get("ip_allowlist", []),
        admin_allowlist=det_cfg.get("admin_allowlist", []),
    )


def build_notifier(config: dict) -> notifier.Notifier:
    notif_cfg = config.get("notifications", {})
    slack = None
    if notif_cfg.get("slack_webhook_url"):
        slack = notifier.SlackConfig(webhook_url=notif_cfg["slack_webhook_url"])

    email = None
    email_cfg = notif_cfg.get("email")
    if email_cfg and email_cfg.get("enabled", True):
        email = notifier.EmailConfig(
            smtp_host=email_cfg["smtp_host"],
            smtp_port=email_cfg.get("smtp_port", 587),
            username=email_cfg.get("username", ""),
            password=email_cfg.get("password", ""),
            from_addr=email_cfg["from_addr"],
            to_addrs=email_cfg["to_addrs"],
            use_tls=email_cfg.get("use_tls", True),
        )
    return notifier.Notifier(slack=slack, email=email)


def cmd_watch(args: argparse.Namespace) -> int:
    config = load_config(args.config)
    engine = build_engine(config)
    notif = build_notifier(config)

    if not notif.slack and not notif.email:
        logger.warning(
            "No notification channels configured — alerts will only be "
            "written to the console/log."
        )

    if args.alert_log:
        Path(args.alert_log).parent.mkdir(parents=True, exist_ok=True)

    logger.info("Watching %s for new events (Ctrl+C to stop)...", args.events)
    try:
        for event in ingest.tail_events(args.events, poll_interval=args.poll_interval):
            alerts = engine.process(event)
            for alert in alerts:
                logger.warning("[%s/%s] %s", alert.severity.upper(), alert.kind, alert.message)
                notif.notify(alert)
                if args.alert_log:
                    _append_alert_log(args.alert_log, alert)
    except KeyboardInterrupt:
        logger.info("Stopped.")
    return 0


def _append_alert_log(path: str, alert: detectors.Alert) -> None:
    with open(path, "a", encoding="utf-8") as f:
        f.write(json.dumps(alert.to_dict()) + "\n")


def cmd_report(args: argparse.Namespace) -> int:
    config = load_config(args.config)
    engine = build_engine(config)

    events = ingest.read_batch(args.events)
    all_alerts = []
    for event in events:
        all_alerts.extend(engine.process(event))

    summary = report_mod.build_summary(events, all_alerts, top_n=args.top_n)
    print(summary.to_text())

    if args.output:
        report_mod.write_json(summary, args.output)
        print(f"\n[+] JSON report written to {args.output}")
    if args.alerts_output:
        output = Path(args.alerts_output)
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(
            "".join(json.dumps(alert.to_dict(), sort_keys=True) + "\n" for alert in all_alerts),
            encoding="utf-8",
        )
        print(f"\n[+] Alert JSONL written to {args.alerts_output}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="logwatcher",
        description="LogWatcher — Windows Event Log anomaly detector",
    )
    p.add_argument("--config", default="config.json", help="Path to config JSON (default: config.json)")
    sub = p.add_subparsers(dest="command", required=True)

    watch = sub.add_parser("watch", help="Tail events and alert in near-real-time")
    watch.add_argument("--events", required=True, help="Path to the JSONL event export")
    watch.add_argument("--config", default=argparse.SUPPRESS, help="Path to config JSON (default: config.json)")
    watch.add_argument("--poll-interval", type=float, default=2.0, help="Seconds between file polls")
    watch.add_argument("--alert-log", help="Append fired alerts to this JSONL file")
    watch.set_defaults(func=cmd_watch)

    rep = sub.add_parser("report", help="Generate a summary report from a batch of events")
    rep.add_argument("--events", required=True, help="Path to the JSONL event export")
    rep.add_argument("--config", default=argparse.SUPPRESS, help="Path to config JSON (default: config.json)")
    rep.add_argument("--top-n", type=int, default=10, help="How many top IPs/users to list")
    rep.add_argument("-o", "--output", help="Write JSON report to this path")
    rep.add_argument("--alerts-output", help="Write detected alerts to JSONL for downstream integrations")
    rep.set_defaults(func=cmd_report)

    return p


def main(argv=None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
