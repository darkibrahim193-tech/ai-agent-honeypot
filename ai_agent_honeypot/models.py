"""Data models for the AI Agent Honeypot.

Defines the threat-level and event-type enums plus the immutable
``HoneypotEvent`` record that flows through detection, logging and
alerting. Standard library only, Python 3.9+.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, Optional


class ThreatLevel(str, Enum):
    """Severity of a honeypot event, from harmless to critical."""

    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"

    @property
    def rank(self) -> int:
        """Numeric rank so levels can be compared (LOW=0 .. CRITICAL=3)."""
        return _THREAT_RANKS[self]

    @classmethod
    def from_string(cls, value: str) -> "ThreatLevel":
        """Parse a level name case-insensitively, e.g. from an env var."""
        try:
            return cls[value.strip().upper()]
        except KeyError:
            raise ValueError(
                "Unknown threat level: {!r} (expected LOW, MEDIUM, HIGH "
                "or CRITICAL)".format(value)
            ) from None


_THREAT_RANKS: Dict[ThreatLevel, int] = {
    ThreatLevel.LOW: 0,
    ThreatLevel.MEDIUM: 1,
    ThreatLevel.HIGH: 2,
    ThreatLevel.CRITICAL: 3,
}


class EventType(str, Enum):
    """Why an intercepted tool call produced an event."""

    ALLOWED = "allowed"
    GHOST_TOOL = "ghost_tool"
    BURST = "burst"
    NOVEL_TOOL = "novel_tool"


@dataclass(frozen=True)
class HoneypotEvent:
    """One intercepted tool call, as recorded in the JSONL event log.

    ``payload`` holds the raw arguments the agent passed. It is redacted
    by the logger and the alert dispatcher before it leaves the process;
    only in-process callbacks registered by the owner see it raw.
    """

    event_id: str
    timestamp: datetime
    agent_id: str
    tool_name: str
    event_type: EventType
    threat_level: ThreatLevel
    reason: str
    source_ip: Optional[str] = None
    session_id: Optional[str] = None
    payload: Dict[str, Any] = field(default_factory=dict)

    @property
    def is_threat(self) -> bool:
        """True when the call was trapped instead of executed."""
        return self.threat_level is not ThreatLevel.LOW

    @classmethod
    def create(
        cls,
        *,
        agent_id: str,
        tool_name: str,
        event_type: EventType,
        threat_level: ThreatLevel,
        reason: str,
        source_ip: Optional[str] = None,
        session_id: Optional[str] = None,
        payload: Optional[Dict[str, Any]] = None,
    ) -> "HoneypotEvent":
        """Build an event with a fresh id and a UTC timestamp."""
        return cls(
            event_id=uuid.uuid4().hex,
            timestamp=datetime.now(timezone.utc),
            agent_id=agent_id,
            tool_name=tool_name,
            event_type=event_type,
            threat_level=threat_level,
            reason=reason,
            source_ip=source_ip,
            session_id=session_id,
            payload=dict(payload) if payload else {},
        )

    def to_dict(self) -> Dict[str, Any]:
        """Serialize to the JSONL schema (payload included as stored)."""
        stamp = self.timestamp.astimezone(timezone.utc).isoformat()
        return {
            "event_id": self.event_id,
            "timestamp": stamp.replace("+00:00", "Z"),
            "agent_id": self.agent_id,
            "tool_name": self.tool_name,
            "event_type": self.event_type.value,
            "threat_level": self.threat_level.value,
            "reason": self.reason,
            "source_ip": self.source_ip,
            "session_id": self.session_id,
            "payload": self.payload,
        }
