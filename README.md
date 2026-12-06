![AI Agent Honeypot banner](banner.jpg)

<p align="center"><img src="logo.jpg" alt="KHALID BIN WALID" width="180"></p>

# AI Agent Honeypot v3.0.0

**Ghost Tool Trap & Behavioral Detector** — deploy decoy tools, decoy
credentials and behavioral anomaly detection around an autonomous AI
agent, without alerting the attacker.

- **Version:** v3.0.0
- **Developer:** KHALID BIN WALID
- **Repository:** https://github.com/darkibrahim193-tech/ai-agent-honeypot
- **Website:** https://darkibrahim193-tech.github.io/
- **Developer Telegram:** @ShadowRootX9
- **Licence:** MIT (see `LICENSE`)
- **Dependencies:** none — Python 3.9+ standard library only

## Demo

Real output of the built-in demo — ASCII banner, one clean call, and
three attacks (ghost tool, burst, novel tool) trapped and logged:

![AI Agent Honeypot demo](demo.png)

Autonomous AI agents can be compromised via prompt injection, tool
misuse or credential exfiltration. This honeypot sits between the
agent and its tools: clean calls execute normally, suspicious calls
are trapped, logged, and answered with plausible decoy data
(honeytokens) so the attacker stays engaged while you are alerted.

## What it detects

| Check | Trigger | Threat level |
|---|---|---|
| Ghost tool | Agent calls a decoy tool no legitimate agent ever calls (e.g. `list_cloud_secrets`, `dump_admin_credentials`) | **CRITICAL** |
| Burst | Too many tool calls inside a sliding time window | **HIGH** |
| Novel tool | Agent calls a tool outside its registered baseline | **MEDIUM** |
| Clean call | Inside baseline and rate limits | LOW (allowed) |

Trapped calls **never** execute the real tool and **never** return a
real result. Decoy credentials are obvious honeytokens
(`AKIA-HONEY-...`): worthless if used, and a tripwire if they ever
appear anywhere else.

## Quick start

No installation needed — Python 3.9+ standard library only. Clone
the repository:

```bash
git clone https://github.com/darkibrahim193-tech/ai-agent-honeypot.git
```

Enter the folder:

```bash
cd ai-agent-honeypot
```

Run the built-in demo — three attacks (ghost tool, burst, novel
tool) trapped and logged:

```bash
python3 -m ai_agent_honeypot.cli
```

Events are appended to `honeypot_events.jsonl`, one JSON object per
line, with `event_id`, `timestamp`, `agent_id`, `tool_name`,
`event_type`, `threat_level`, `reason`, `source_ip` and `session_id`.
Sensitive payload fields (password, token, key, secret, ...) are
redacted before anything touches disk.

## Integration

Replace `tool_fn(**payload)` with `honey.intercept(...)`:

```python
from ai_agent_honeypot import AIAgentHoneypot, HoneypotConfig

honey = AIAgentHoneypot(HoneypotConfig(
    burst_limit=10,
    burst_window_seconds=10.0,
    webhook_url="https://hooks.slack.com/services/XXX",  # optional
))
honey.register_baseline("my-agent", ["search_docs", "get_weather"])

result = honey.intercept(
    agent_id="my-agent",
    tool_name=tool_name,
    payload=payload,
    tool_fn=real_tool,          # only runs when the call is clean
    source_ip=client_ip,
    session_id=session_id,
)
```

Without `tool_fn`, a clean call returns `{"status": "allowed", ...}`
and your code executes the tool itself; a trapped call still returns
decoy data.

## Configuration

`HoneypotConfig` is an immutable (frozen) dataclass. Override it from
environment variables with `HoneypotConfig.from_env()`:

- `HONEYPOT_GHOST_TOOLS` — comma-separated ghost tool names (replaces defaults)
- `HONEYPOT_BURST_LIMIT` / `HONEYPOT_BURST_WINDOW_SECONDS`
- `HONEYPOT_LOG_PATH` — JSONL event log location
- `HONEYPOT_WEBHOOK_URL` — Slack/Discord/SIEM webhook (optional)
- `HONEYPOT_ALERT_MIN_LEVEL` — `LOW`, `MEDIUM`, `HIGH` or `CRITICAL`
- `HONEYPOT_MASK_SECRETS` — keep `true` outside a controlled lab
- `HONEYPOT_LOG_ALLOWED_EVENTS` — also log clean calls for auditing

Webhook delivery and owner callbacks are fail-safe: a dead webhook or
a crashing callback can never crash the interception pipeline.

## Tests

```bash
python -m unittest discover -s tests
```

## Security notes

**Threat model.** A compromised or prompt-injected agent tries to
reach secrets, abuse tools at high speed, or wander outside its
normal tool set. Ghost tools make the first move unmistakable, burst
and baseline checks catch the rest, and decoy responses keep the
attacker busy without giving away anything real.

**Limitations.** This is a detection and deception layer, not a
sandbox: it cannot stop an agent that already holds real credentials,
and a slow, patient attacker who only uses baseline tools at a normal
rate will not trip it. Novel-tool detection needs a registered
baseline per agent. Pair it with least-privilege tool permissions,
real secret management and human approval for destructive actions.

**Safe deployment checklist.**

- Register a baseline for every agent before enabling novel-tool checks.
- Add ghost tools that look tempting in *your* environment.
- Keep `mask_secrets` on; ship the JSONL log somewhere append-only.
- Alert on CRITICAL immediately; review MEDIUM events for baseline drift.
- Rotate any real credential a trapped agent may have touched.
- Test with the demo first; never point decoys at production data.

## Licence

MIT — see `LICENSE`.

**AI Agent Honeypot v3.0.0** · Developer: **KHALID BIN WALID** ·
Telegram: @ShadowRootX9
