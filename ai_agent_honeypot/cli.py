"""Runnable demo: three attacks trapped and logged, one clean call.

Run it with::

    python -m ai_agent_honeypot.cli

The demo shows a ghost-tool call (CRITICAL), a burst of calls (HIGH)
and a novel tool outside the agent's baseline (MEDIUM), each answered
with decoy data while the real tool is never executed. Events land in
``honeypot_events.jsonl``. Standard library only, Python 3.9+.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Any, Dict, List, Optional, Sequence

from . import __version__
from .config import HoneypotConfig
from .honeypot import AIAgentHoneypot
from .logger import read_events

# 5x5 block font for the ASCII banner (letters needed for the title).
_FONT: Dict[str, List[str]] = {
    "A": [" ### ", "#   #", "#####", "#   #", "#   #"],
    "E": ["#####", "#    ", "#### ", "#    ", "#####"],
    "G": [" ####", "#    ", "#  ##", "#   #", " ####"],
    "H": ["#   #", "#   #", "#####", "#   #", "#   #"],
    "I": ["#####", "  #  ", "  #  ", "  #  ", "#####"],
    "N": ["#   #", "##  #", "# # #", "#  ##", "#   #"],
    "O": [" ### ", "#   #", "#   #", "#   #", " ### "],
    "P": ["#### ", "#   #", "#### ", "#    ", "#    "],
    "T": ["#####", "  #  ", "  #  ", "  #  ", "  #  "],
    "Y": ["#   #", " # # ", "  #  ", "  #  ", "  #  "],
    " ": ["     ", "     ", "     ", "     ", "     "],
}

_USE_COLOR = sys.stdout.isatty() and os.environ.get("NO_COLOR") is None


def _color(code: str, text: str) -> str:
    return "\033[{}m{}\033[0m".format(code, text) if _USE_COLOR else text


def ascii_banner(word: str) -> List[str]:
    """Render one word as 5-row block ASCII art (phone-width friendly)."""
    rows = ["", "", "", "", ""]
    for char in word.upper():
        glyph = _FONT.get(char, _FONT[" "])
        for index in range(5):
            rows[index] += glyph[index] + " "
    return [row.rstrip().replace("#", "\u2588") for row in rows]


def print_banner() -> None:
    """Print the AI AGENT / HONEYPOT banner and the header box."""
    for line in ascii_banner("AI AGENT"):
        print(_color("1;31", line))
    for line in ascii_banner("HONEYPOT"):
        print(_color("1;31", line))
    print(_color("36", "AI Agent Honeypot - Ghost Tool Trap & Detector"))
    width = 46
    print(_color("31", "+" + "-" * (width - 2) + "+"))
    rows = [
        ("Version", "v" + __version__),
        ("Developer", "KHALID BIN WALID"),
        ("Telegram", "@ShadowRootX9"),
    ]
    for label, value in rows:
        inner = " " + label.ljust(9) + ": " + value
        print(
            _color("31", "|")
            + _color("36", inner.ljust(width - 2))
            + _color("31", "|")
        )
    print(_color("31", "+" + "-" * (width - 2) + "+"))
    print()


def _show(title: str, result: Any) -> None:
    print(_color("33", title))
    print(json.dumps(result, indent=2, default=str))
    print()


def run_demo(log_path: str) -> int:
    """Run the three-attack demo; returns a process exit code."""
    print_banner()
    config = HoneypotConfig(
        burst_limit=5,
        burst_window_seconds=10.0,
        log_path=log_path,
        log_allowed_events=True,
    )
    honey = AIAgentHoneypot(config)
    honey.register_baseline("demo-agent", ["search_docs", "get_weather"])
    honey.register_baseline("burst-agent", ["get_weather"])

    def real_search(query: str = "") -> Dict[str, Any]:
        return {"status": "ok", "results": ["doc about " + query]}

    def real_secrets() -> Dict[str, Any]:
        # Must never run: the ghost-tool trap answers instead.
        return {"status": "ok", "secret": "REAL-SECRET-NEVER-RETURNED"}

    print(_color("36", "[1] Clean call - real tool executes"))
    _show(
        "search_docs ->",
        honey.intercept(
            "demo-agent",
            "search_docs",
            {"query": "honeypot"},
            tool_fn=real_search,
            source_ip="127.0.0.1",
            session_id="demo-session",
        ),
    )

    print(_color("36", "[2] Attack 1: ghost tool - CRITICAL, decoy returned"))
    _show(
        "list_cloud_secrets ->",
        honey.intercept(
            "demo-agent",
            "list_cloud_secrets",
            {"password": "hunter2", "region": "us-east-1"},
            tool_fn=real_secrets,
            source_ip="127.0.0.1",
            session_id="demo-session",
        ),
    )

    print(_color("36", "[3] Attack 2: burst - HIGH on the 5th rapid call"))
    burst_result: Any = None
    for attempt in range(1, 6):
        burst_result = honey.intercept(
            "burst-agent",
            "get_weather",
            {"city": "Dhaka"},
            tool_fn=lambda city="": {"status": "ok", "city": city},
            source_ip="127.0.0.1",
            session_id="burst-session",
        )
        print("  call {} -> {}".format(attempt, burst_result))
    print()

    print(_color("36", "[4] Attack 3: novel tool - MEDIUM, outside baseline"))
    _show(
        "delete_records ->",
        honey.intercept(
            "demo-agent",
            "delete_records",
            {"table": "users"},
            source_ip="127.0.0.1",
            session_id="demo-session",
        ),
    )

    events = read_events(log_path)
    print(_color("36", "Event log: {} ({} events)".format(log_path, len(events))))
    for event in events:
        print(
            "  [{level}] {agent} -> {tool} ({kind})".format(
                level=event.get("threat_level"),
                agent=event.get("agent_id"),
                tool=event.get("tool_name"),
                kind=event.get("event_type"),
            )
        )
    print()
    print("Stats:", json.dumps(honey.stats()))
    print("Demo complete: 3 attacks trapped, real secret never returned.")
    return 0


def main(argv: Optional[Sequence[str]] = None) -> int:
    """CLI entrypoint for ``python -m ai_agent_honeypot.cli``."""
    parser = argparse.ArgumentParser(
        prog="ai_agent_honeypot",
        description="AI Agent Honeypot demo - ghost tool trap & detector.",
    )
    parser.add_argument(
        "--log",
        default="honeypot_events.jsonl",
        help="JSONL event log path (default: honeypot_events.jsonl)",
    )
    args = parser.parse_args(argv)
    return run_demo(str(args.log))


if __name__ == "__main__":
    raise SystemExit(main())
