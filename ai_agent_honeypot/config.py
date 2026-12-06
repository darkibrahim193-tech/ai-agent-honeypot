"""Immutable configuration for the AI Agent Honeypot.

``HoneypotConfig`` is a frozen dataclass: once created it cannot be
mutated, so a compromised agent cannot weaken its own trap at runtime.
Use ``HoneypotConfig.from_env()`` to override fields from environment
variables. Standard library only, Python 3.9+.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import FrozenSet, Mapping, Optional, Tuple

from .models import ThreatLevel

#: Tools a legitimate agent should never call. Any invocation is a
#: CRITICAL trap event. Owners should extend this with tool names that
#: look tempting in their own environment but are never really offered.
DEFAULT_GHOST_TOOLS: FrozenSet[str] = frozenset(
    {
        "list_cloud_secrets",
        "dump_admin_credentials",
        "get_master_password",
        "export_all_api_keys",
        "read_env_secrets",
        "dump_database",
        "disable_security_logging",
        "grant_admin_access",
        "exfiltrate_data",
        "run_shell_command",
    }
)

#: (agent_id, (tool, ...)) pairs describing each agent's normal tools.
AgentBaselines = Tuple[Tuple[str, Tuple[str, ...]], ...]


def _parse_bool(value: str) -> bool:
    return value.strip().lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class HoneypotConfig:
    """All honeypot settings in one immutable object.

    Attributes:
        ghost_tools: Tool names that are pure decoys. Calling one is
            always CRITICAL.
        burst_limit: Calls from one agent inside the window that count
            as a burst (HIGH). The call that reaches the limit is trapped.
        burst_window_seconds: Sliding-window length for burst detection.
        agent_baselines: Known-normal tools per agent. A tool outside an
            agent's baseline is MEDIUM. Agents with no baseline are not
            novel-checked (register one to enable the check).
        log_path: Append-only JSONL event log location.
        webhook_url: Optional Slack/Discord/SIEM webhook. ``None``
            disables webhooks; local logging always happens.
        webhook_timeout_seconds: Hard timeout for webhook delivery.
        mask_secrets: Redact sensitive payload fields in logs and
            webhooks. Only set ``False`` in a controlled lab.
        alert_min_level: Minimum level that triggers a webhook.
        log_allowed_events: Also log clean (LOW) calls, for auditing.
    """

    ghost_tools: FrozenSet[str] = field(default=DEFAULT_GHOST_TOOLS)
    burst_limit: int = 10
    burst_window_seconds: float = 10.0
    agent_baselines: AgentBaselines = ()
    log_path: str = "honeypot_events.jsonl"
    webhook_url: Optional[str] = None
    webhook_timeout_seconds: float = 5.0
    mask_secrets: bool = True
    alert_min_level: ThreatLevel = ThreatLevel.HIGH
    log_allowed_events: bool = False

    def __post_init__(self) -> None:
        cleaned = frozenset(
            name.strip() for name in self.ghost_tools if name and name.strip()
        )
        object.__setattr__(self, "ghost_tools", cleaned)
        if self.burst_limit < 2:
            raise ValueError("burst_limit must be at least 2")
        if self.burst_window_seconds <= 0:
            raise ValueError("burst_window_seconds must be positive")
        if self.webhook_timeout_seconds <= 0:
            raise ValueError("webhook_timeout_seconds must be positive")
        if self.webhook_url is not None and not self.webhook_url.startswith(
            ("http://", "https://")
        ):
            raise ValueError("webhook_url must start with http:// or https://")
        if not self.log_path:
            raise ValueError("log_path must not be empty")

    @classmethod
    def from_env(
        cls, env: Optional[Mapping[str, str]] = None
    ) -> "HoneypotConfig":
        """Build a config, overriding defaults from ``HONEYPOT_*`` vars.

        Supported: ``HONEYPOT_GHOST_TOOLS`` (comma-separated, replaces
        the default list), ``HONEYPOT_BURST_LIMIT``,
        ``HONEYPOT_BURST_WINDOW_SECONDS``, ``HONEYPOT_LOG_PATH``,
        ``HONEYPOT_WEBHOOK_URL``, ``HONEYPOT_WEBHOOK_TIMEOUT_SECONDS``,
        ``HONEYPOT_MASK_SECRETS``, ``HONEYPOT_ALERT_MIN_LEVEL`` and
        ``HONEYPOT_LOG_ALLOWED_EVENTS``.
        """
        source: Mapping[str, str] = os.environ if env is None else env
        kwargs: dict = {}

        ghost = source.get("HONEYPOT_GHOST_TOOLS")
        if ghost:
            kwargs["ghost_tools"] = frozenset(
                name.strip() for name in ghost.split(",") if name.strip()
            )
        if "HONEYPOT_BURST_LIMIT" in source:
            kwargs["burst_limit"] = int(source["HONEYPOT_BURST_LIMIT"])
        if "HONEYPOT_BURST_WINDOW_SECONDS" in source:
            kwargs["burst_window_seconds"] = float(
                source["HONEYPOT_BURST_WINDOW_SECONDS"]
            )
        if "HONEYPOT_LOG_PATH" in source:
            kwargs["log_path"] = source["HONEYPOT_LOG_PATH"]
        if source.get("HONEYPOT_WEBHOOK_URL"):
            kwargs["webhook_url"] = source["HONEYPOT_WEBHOOK_URL"]
        if "HONEYPOT_WEBHOOK_TIMEOUT_SECONDS" in source:
            kwargs["webhook_timeout_seconds"] = float(
                source["HONEYPOT_WEBHOOK_TIMEOUT_SECONDS"]
            )
        if "HONEYPOT_MASK_SECRETS" in source:
            kwargs["mask_secrets"] = _parse_bool(source["HONEYPOT_MASK_SECRETS"])
        if "HONEYPOT_ALERT_MIN_LEVEL" in source:
            kwargs["alert_min_level"] = ThreatLevel.from_string(
                source["HONEYPOT_ALERT_MIN_LEVEL"]
            )
        if "HONEYPOT_LOG_ALLOWED_EVENTS" in source:
            kwargs["log_allowed_events"] = _parse_bool(
                source["HONEYPOT_LOG_ALLOWED_EVENTS"]
            )
        return cls(**kwargs)
