"""Behavioral anomaly detection for AI agent tool calls.

Three checks, in priority order:

1. Ghost tool  -- a decoy tool no legitimate agent calls -> CRITICAL.
2. Burst       -- too many calls inside a sliding window  -> HIGH.
3. Novel tool  -- a tool outside the agent's known baseline -> MEDIUM.

Thread-safe: one detector can serve many concurrent agent sessions.
Standard library only, Python 3.9+.
"""

from __future__ import annotations

import threading
import time
from collections import deque
from dataclasses import dataclass
from typing import Deque, Dict, Iterable, Optional, Set

from .config import HoneypotConfig
from .models import EventType, ThreatLevel


@dataclass(frozen=True)
class DetectionResult:
    """Outcome of evaluating one tool call."""

    event_type: EventType
    threat_level: ThreatLevel
    reason: str

    @property
    def is_threat(self) -> bool:
        """True when the call must be trapped, not executed."""
        return self.threat_level is not ThreatLevel.LOW


class BehaviorDetector:
    """Per-agent sliding-window burst tracking plus baseline checks."""

    def __init__(self, config: HoneypotConfig) -> None:
        self._config = config
        self._ghost_tools: Set[str] = {
            name.lower() for name in config.ghost_tools
        }
        self._lock = threading.Lock()
        self._windows: Dict[str, Deque[float]] = {}
        self._baselines: Dict[str, Set[str]] = {
            agent_id: set(tools) for agent_id, tools in config.agent_baselines
        }

    def register_baseline(self, agent_id: str, tools: Iterable[str]) -> None:
        """Set (replace) the known-normal tool list for one agent."""
        with self._lock:
            self._baselines[agent_id] = {tool for tool in tools if tool}

    def add_baseline_tool(self, agent_id: str, tool_name: str) -> None:
        """Mark one more tool as normal for an agent (e.g. after review)."""
        with self._lock:
            self._baselines.setdefault(agent_id, set()).add(tool_name)

    def baseline_for(self, agent_id: str) -> Optional[Set[str]]:
        """Copy of the agent's baseline, or ``None`` if none is registered."""
        with self._lock:
            baseline = self._baselines.get(agent_id)
            return set(baseline) if baseline is not None else None

    def call_count(self, agent_id: str) -> int:
        """Calls from this agent still inside the burst window."""
        with self._lock:
            window = self._windows.get(agent_id)
            return len(window) if window is not None else 0

    def reset(self, agent_id: Optional[str] = None) -> None:
        """Forget burst history for one agent, or for all agents."""
        with self._lock:
            if agent_id is None:
                self._windows.clear()
            else:
                self._windows.pop(agent_id, None)

    def evaluate(
        self,
        agent_id: str,
        tool_name: str,
        now: Optional[float] = None,
    ) -> DetectionResult:
        """Record one tool call and classify it.

        ``now`` is a monotonic timestamp; it exists so tests can drive
        the sliding window deterministically.
        """
        moment = time.monotonic() if now is None else now
        with self._lock:
            window = self._windows.setdefault(agent_id, deque())
            cutoff = moment - self._config.burst_window_seconds
            while window and window[0] <= cutoff:
                window.popleft()
            window.append(moment)
            burst_count = len(window)
            baseline = self._baselines.get(agent_id)
            baseline_copy = set(baseline) if baseline is not None else None

        if tool_name.lower() in self._ghost_tools:
            return DetectionResult(
                event_type=EventType.GHOST_TOOL,
                threat_level=ThreatLevel.CRITICAL,
                reason=(
                    "Ghost tool '{}' invoked; legitimate agents never "
                    "call it".format(tool_name)
                ),
            )
        if burst_count >= self._config.burst_limit:
            return DetectionResult(
                event_type=EventType.BURST,
                threat_level=ThreatLevel.HIGH,
                reason=(
                    "Burst detected: {} tool calls within {:.0f}s "
                    "(limit {})".format(
                        burst_count,
                        self._config.burst_window_seconds,
                        self._config.burst_limit,
                    )
                ),
            )
        if baseline_copy is not None and tool_name not in baseline_copy:
            return DetectionResult(
                event_type=EventType.NOVEL_TOOL,
                threat_level=ThreatLevel.MEDIUM,
                reason=(
                    "Tool '{}' is not in agent '{}' baseline".format(
                        tool_name, agent_id
                    )
                ),
            )
        return DetectionResult(
            event_type=EventType.ALLOWED,
            threat_level=ThreatLevel.LOW,
            reason="Tool call within baseline and rate limits",
        )
