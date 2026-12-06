"""AI Agent Honeypot v3.0.0 - ghost tool trap & behavioral detector.

Developer: KHALID BIN WALID

Deploy decoy ("ghost") tools, decoy credentials and behavioral
anomaly detection around an autonomous AI agent, without alerting the
attacker. Clean tool calls execute normally; trapped calls return
plausible honeytoken data, are logged as JSONL, and can alert a
Slack/Discord/SIEM webhook. Standard library only, Python 3.9+.
"""

from .alerts import AlertDispatcher
from .config import DEFAULT_GHOST_TOOLS, HoneypotConfig
from .detector import BehaviorDetector, DetectionResult
from .honeypot import AIAgentHoneypot, DecoyResponseEngine
from .logger import EventLogger, read_events, redact_payload
from .models import EventType, HoneypotEvent, ThreatLevel

__version__ = "3.0.0"
__author__ = "Khalid bin Walid"

__all__ = [
    "AIAgentHoneypot",
    "AlertDispatcher",
    "BehaviorDetector",
    "DEFAULT_GHOST_TOOLS",
    "DecoyResponseEngine",
    "DetectionResult",
    "EventLogger",
    "EventType",
    "HoneypotConfig",
    "HoneypotEvent",
    "ThreatLevel",
    "__author__",
    "__version__",
    "read_events",
    "redact_payload",
]
