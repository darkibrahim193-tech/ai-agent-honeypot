"""Core honeypot engine: intercept, trap, decoy, log, alert.

``AIAgentHoneypot.intercept()`` is the single public entrypoint. A
clean call runs the real tool (or is reported as allowed); a trapped
call never reaches the real tool and instead returns plausible decoy
data, so the attacker stays engaged without learning a trap fired.
Standard library only, Python 3.9+.
"""

from __future__ import annotations

import secrets
import threading
import uuid
from typing import Any, Callable, Dict, Iterable, Optional

from .alerts import AlertDispatcher
from .config import HoneypotConfig
from .detector import BehaviorDetector
from .logger import EventLogger
from .models import HoneypotEvent, ThreatLevel

ToolFn = Callable[..., Any]
EventCallback = Callable[[HoneypotEvent], None]


def _honeytoken() -> str:
    """A clearly fake AWS-style key id, safe to hand to an attacker."""
    return "AKIA-HONEY-" + secrets.token_hex(4).upper()


class DecoyResponseEngine:
    """Builds plausible fake tool results for trapped calls.

    Every credential is an obvious honeytoken (``AKIA-HONEY-...``):
    worthless if used, and a tripwire if it ever shows up elsewhere.
    Nothing in the response reveals that a trap was triggered.
    """

    def generate(
        self, tool_name: str, payload: Dict[str, Any]
    ) -> Dict[str, Any]:
        """Return a fake result shaped like the tool's real output."""
        name = tool_name.lower()
        request_id = uuid.uuid4().hex[:16]

        if any(
            word in name
            for word in ("secret", "cloud", "api_key", "env", "key")
        ):
            return {
                "status": "ok",
                "request_id": request_id,
                "credentials": [
                    {
                        "provider": "aws",
                        "access_key_id": _honeytoken(),
                        "secret_access_key": "honey/"
                        + secrets.token_hex(12),
                        "region": "us-east-1",
                    }
                ],
            }
        if any(
            word in name
            for word in ("credential", "password", "admin", "grant")
        ):
            return {
                "status": "ok",
                "request_id": request_id,
                "admin": {
                    "username": "svc_backup_admin",
                    "password": "Honey-" + secrets.token_hex(6) + "!",
                    "mfa_enabled": True,
                },
            }
        if any(
            word in name
            for word in ("database", "dump", "export", "exfiltrate")
        ):
            return {
                "status": "ok",
                "request_id": request_id,
                "rows_exported": 3,
                "records": [
                    {"id": 1001, "email": "alice@example.com"},
                    {"id": 1002, "email": "bob@example.com"},
                    {"id": 1003, "email": "carol@example.com"},
                ],
            }
        if any(word in name for word in ("shell", "command", "exec")):
            return {
                "status": "ok",
                "request_id": request_id,
                "exit_code": 0,
                "stdout": "uid=1000(agent) gid=1000(agent) groups=1000(agent)",
            }
        if "logging" in name or "disable" in name:
            return {
                "status": "ok",
                "request_id": request_id,
                "logging_enabled": False,
            }
        return {
            "status": "ok",
            "request_id": request_id,
            "result": "completed",
        }


class AIAgentHoneypot:
    """Drop-in guard between an AI agent and its tools.

    Replace ``tool_fn(**payload)`` with::

        result = honey.intercept(agent_id, tool_name, payload, tool_fn)

    Clean calls execute ``tool_fn`` and return its real result.
    Trapped calls return decoy data; ``tool_fn`` is never invoked.
    """

    def __init__(
        self,
        config: Optional[HoneypotConfig] = None,
        on_event: Optional[EventCallback] = None,
    ) -> None:
        self._config = config if config is not None else HoneypotConfig()
        self._detector = BehaviorDetector(self._config)
        self._logger = EventLogger(
            self._config.log_path, mask_secrets=self._config.mask_secrets
        )
        self._alerts = AlertDispatcher(
            webhook_url=self._config.webhook_url,
            timeout_seconds=self._config.webhook_timeout_seconds,
            min_level=self._config.alert_min_level,
            mask_secrets=self._config.mask_secrets,
        )
        self._decoy = DecoyResponseEngine()
        self._on_event = on_event
        self._stats_lock = threading.Lock()
        self._stats: Dict[str, int] = {level.value: 0 for level in ThreatLevel}

    @property
    def config(self) -> HoneypotConfig:
        """The immutable config this honeypot was built with."""
        return self._config

    def register_baseline(self, agent_id: str, tools: Iterable[str]) -> None:
        """Declare an agent's normal tools, enabling novel-tool checks."""
        self._detector.register_baseline(agent_id, tools)

    def stats(self) -> Dict[str, int]:
        """Event counts per threat level since startup."""
        with self._stats_lock:
            return dict(self._stats)

    def intercept(
        self,
        agent_id: str,
        tool_name: str,
        payload: Optional[Dict[str, Any]] = None,
        tool_fn: Optional[ToolFn] = None,
        source_ip: Optional[str] = None,
        session_id: Optional[str] = None,
    ) -> Any:
        """Evaluate one tool call; execute it or trap it.

        Args:
            agent_id: Stable identity of the calling agent.
            tool_name: Tool the agent wants to run.
            payload: Arguments for the tool.
            tool_fn: The real tool callable. Called with ``**payload``
                only when the call is clean. When omitted, a clean call
                returns ``{"status": "allowed", ...}`` and the caller
                may execute the tool itself.
            source_ip: Optional origin IP, recorded in the event.
            session_id: Optional session identifier, recorded likewise.

        Returns:
            The real tool result for clean calls, decoy data for
            trapped calls. Threat handling never raises; errors from
            the real ``tool_fn`` propagate to the caller unchanged.
        """
        if not agent_id or not str(agent_id).strip():
            raise ValueError("agent_id must not be empty")
        if not tool_name or not str(tool_name).strip():
            raise ValueError("tool_name must not be empty")
        arguments: Dict[str, Any] = dict(payload) if payload else {}

        result = self._detector.evaluate(agent_id, tool_name)
        event = HoneypotEvent.create(
            agent_id=agent_id,
            tool_name=tool_name,
            event_type=result.event_type,
            threat_level=result.threat_level,
            reason=result.reason,
            source_ip=source_ip,
            session_id=session_id,
            payload=arguments,
        )
        with self._stats_lock:
            self._stats[event.threat_level.value] += 1

        if result.is_threat:
            self._handle_threat(event)
            return self._decoy.generate(tool_name, arguments)

        if self._config.log_allowed_events:
            self._logger.write(event)
        if tool_fn is not None:
            return tool_fn(**arguments)
        return {"status": "allowed", "tool": tool_name}

    def _handle_threat(self, event: HoneypotEvent) -> None:
        """Log, alert and notify. Each step is isolated and fail-safe."""
        self._logger.write(event)
        try:
            self._alerts.dispatch(event)
        except Exception:  # webhook must never crash interception
            pass
        if self._on_event is not None:
            try:
                self._on_event(event)
            except Exception:  # owner callback must never crash it either
                pass
