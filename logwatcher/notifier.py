"""
notifier.py — Multi-channel alert notification (Slack webhook + email SMTP).

Both channels are optional and independently configured — LogWatcher
runs fine with neither (alerts just print to console/log) or either
one alone. Delivery failures are caught and logged rather than
crashing the watcher, since a flaky mail server shouldn't take down
log monitoring.
"""

import json
import logging
import smtplib
import urllib.error
import urllib.request
from dataclasses import dataclass
from email.mime.text import MIMEText
from typing import List, Optional

from .detectors import Alert

logger = logging.getLogger("logwatcher.notifier")

SEVERITY_EMOJI = {
    "low": ":large_blue_circle:",
    "medium": ":large_yellow_circle:",
    "high": ":red_circle:",
    "critical": ":rotating_light:",
}


@dataclass
class SlackConfig:
    webhook_url: str


@dataclass
class EmailConfig:
    smtp_host: str
    smtp_port: int
    username: str
    password: str
    from_addr: str
    to_addrs: List[str]
    use_tls: bool = True


class Notifier:
    def __init__(self, slack: Optional[SlackConfig] = None,
                 email: Optional[EmailConfig] = None):
        self.slack = slack
        self.email = email

    def notify(self, alert: Alert) -> None:
        """Send `alert` through every configured channel. Never raises."""
        if self.slack:
            self._send_slack(alert)
        if self.email:
            self._send_email(alert)
        if not self.slack and not self.email:
            logger.info("ALERT (no channels configured): %s", alert.message)

    # -- Slack -------------------------------------------------------

    def _send_slack(self, alert: Alert) -> None:
        emoji = SEVERITY_EMOJI.get(alert.severity, ":warning:")
        payload = {
            "text": (f"{emoji} *LogWatcher [{alert.severity.upper()}] "
                     f"{alert.kind.replace('_', ' ').title()}*\n"
                     f"{alert.message}\n"
                     f"Host: `{alert.computer}` · Time: `{alert.timestamp.isoformat()}`")
        }
        body = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            self.slack.webhook_url, data=body,
            headers={"Content-Type": "application/json"},
        )
        try:
            urllib.request.urlopen(req, timeout=5)
        except (urllib.error.URLError, TimeoutError) as exc:
            logger.warning("Slack notification failed: %s", exc)

    # -- Email ---------------------------------------------------------

    def _send_email(self, alert: Alert) -> None:
        subject = f"[LogWatcher] {alert.severity.upper()} — {alert.kind.replace('_', ' ').title()}"
        body = (
            f"{alert.message}\n\n"
            f"Event ID:  {alert.event_id}\n"
            f"Computer:  {alert.computer}\n"
            f"User:      {alert.target_user or '-'}\n"
            f"Source IP: {alert.source_ip or '-'}\n"
            f"Time:      {alert.timestamp.isoformat()}\n"
        )
        msg = MIMEText(body)
        msg["Subject"] = subject
        msg["From"] = self.email.from_addr
        msg["To"] = ", ".join(self.email.to_addrs)

        try:
            with smtplib.SMTP(self.email.smtp_host, self.email.smtp_port, timeout=10) as server:
                if self.email.use_tls:
                    server.starttls()
                if self.email.username:
                    server.login(self.email.username, self.email.password)
                server.sendmail(self.email.from_addr, self.email.to_addrs, msg.as_string())
        except (smtplib.SMTPException, OSError, TimeoutError) as exc:
            logger.warning("Email notification failed: %s", exc)
