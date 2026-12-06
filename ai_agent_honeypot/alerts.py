"""Alert dispatch: local logging always, webhook when configured.

The webhook payload carries both ``text`` (Slack) and ``content``
(Discord) summaries plus the full redacted ``event`` object for a
SIEM. Delivery uses ``urllib.request`` only, has a hard timeout, and
never raises: a dead webhook must not crash the interceptor.
Standard library only, Python 3.9+.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from typing import Optional

from .logger import redact_payload
from .models import HoneypotEvent, ThreatLevel


class AlertDispatcher:
    """Sends threat events to an optional webhook, fail-safe."""

    def __init__(
        self,
        webhook_url: Optional[str] = None,
        timeout_seconds: float = 5.0,
        min_level: ThreatLevel = ThreatLevel.HIGH,
        mask_secrets: bool = True,
    ) -> None:
        self._webhook_url = webhook_url
        self._timeout = timeout_seconds
        self._min_level = min_level
        self._mask_secrets = mask_secrets

    @property
    def enabled(self) -> bool:
        """True when a webhook URL is configured."""
        return bool(self._webhook_url)

    def dispatch(self, event: HoneypotEvent) -> bool:
        """Send one event if it meets the level threshold.

        Returns True only when the webhook accepted the alert.
        Never raises.
        """
        if not self._webhook_url:
            return False
        if event.threat_level.rank < self._min_level.rank:
            return False
        summary = (
            "[AI Agent Honeypot] {} threat: agent '{}' called '{}' "
            "({})".format(
                event.threat_level.value,
                event.agent_id,
                event.tool_name,
                event.reason,
            )
        )
        record = event.to_dict()
        if self._mask_secrets:
            record["payload"] = redact_payload(event.payload)
        body = json.dumps(
            {"text": summary, "content": summary, "event": record},
            default=str,
        ).encode("utf-8")
        request = urllib.request.Request(
            self._webhook_url,
            data=body,
            headers={
                "Content-Type": "application/json",
                "User-Agent": "ai-agent-honeypot",
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(
                request, timeout=self._timeout
            ) as response:
                status = int(getattr(response, "status", 200))
                return 200 <= status < 300
        except (urllib.error.URLError, OSError, ValueError):
            return False
