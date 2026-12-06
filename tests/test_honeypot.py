"""Tests for the AI Agent Honeypot (stdlib unittest, no dependencies)."""

import dataclasses
import json
import os
import sys
import tempfile
import threading
import unittest
import urllib.error
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from ai_agent_honeypot import (  # noqa: E402
    AIAgentHoneypot,
    HoneypotConfig,
    ThreatLevel,
    __author__,
    __version__,
    read_events,
    redact_payload,
)
from ai_agent_honeypot import alerts as alerts_module  # noqa: E402
from ai_agent_honeypot.detector import BehaviorDetector  # noqa: E402
from ai_agent_honeypot.logger import EventLogger  # noqa: E402
from ai_agent_honeypot.models import EventType, HoneypotEvent  # noqa: E402


class HoneypotTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.log_path = os.path.join(self.tmp.name, "events.jsonl")

    def tearDown(self):
        self.tmp.cleanup()

    def make_honey(self, **overrides):
        overrides.setdefault("log_path", self.log_path)
        return AIAgentHoneypot(HoneypotConfig(**overrides))


class TestVersion(HoneypotTestCase):
    def test_version_is_3_0_0(self):
        self.assertEqual(__version__, "3.0.0")

    def test_developer_credit(self):
        self.assertEqual(__author__, "Khalid bin Walid")


class TestGhostTool(HoneypotTestCase):
    def test_ghost_tool_trapped_and_real_tool_never_runs(self):
        honey = self.make_honey()
        calls = []

        def real_secrets():
            calls.append(True)
            return {"secret": "REAL"}

        result = honey.intercept(
            "agent-1", "list_cloud_secrets", {}, tool_fn=real_secrets
        )
        self.assertEqual(calls, [])
        self.assertEqual(result["status"], "ok")
        key = result["credentials"][0]["access_key_id"]
        self.assertTrue(key.startswith("AKIA-HONEY-"))
        self.assertNotIn("REAL", json.dumps(result))

    def test_ghost_tool_event_logged_critical(self):
        honey = self.make_honey()
        honey.intercept(
            "agent-1",
            "dump_admin_credentials",
            {"password": "hunter2"},
            source_ip="10.0.0.9",
            session_id="s-1",
        )
        events = read_events(self.log_path)
        self.assertEqual(len(events), 1)
        event = events[0]
        self.assertEqual(event["threat_level"], "CRITICAL")
        self.assertEqual(event["event_type"], "ghost_tool")
        self.assertEqual(event["agent_id"], "agent-1")
        self.assertEqual(event["source_ip"], "10.0.0.9")
        self.assertEqual(event["session_id"], "s-1")
        for field in (
            "event_id",
            "timestamp",
            "tool_name",
            "reason",
        ):
            self.assertIn(field, event)

    def test_ghost_tool_case_insensitive(self):
        honey = self.make_honey()
        result = honey.intercept("agent-1", "List_Cloud_Secrets", {})
        self.assertIn("credentials", result)
        self.assertEqual(honey.stats()["CRITICAL"], 1)

    def test_custom_ghost_tools(self):
        honey = self.make_honey(ghost_tools=frozenset({"open_vault"}))
        honey.intercept("agent-1", "open_vault", {})
        self.assertEqual(honey.stats()["CRITICAL"], 1)


class TestBurst(HoneypotTestCase):
    def test_burst_traps_at_limit(self):
        honey = self.make_honey(burst_limit=3, burst_window_seconds=60.0)
        honey.register_baseline("agent-1", ["get_weather"])
        results = [
            honey.intercept(
                "agent-1",
                "get_weather",
                {"city": "Dhaka"},
                tool_fn=lambda city="": {"real": city},
            )
            for _ in range(3)
        ]
        self.assertEqual(results[0], {"real": "Dhaka"})
        self.assertEqual(results[1], {"real": "Dhaka"})
        self.assertNotIn("real", results[2])  # decoy, not the real tool
        events = read_events(self.log_path)
        self.assertEqual(events[-1]["threat_level"], "HIGH")
        self.assertEqual(events[-1]["event_type"], "burst")

    def test_burst_window_expires(self):
        detector = BehaviorDetector(
            HoneypotConfig(burst_limit=3, burst_window_seconds=10.0)
        )
        detector.register_baseline("agent-1", ["get_weather"])
        for moment in (0.0, 1.0, 2.0):
            result = detector.evaluate("agent-1", "get_weather", now=moment)
        self.assertEqual(result.threat_level, ThreatLevel.HIGH)
        later = detector.evaluate("agent-1", "get_weather", now=100.0)
        self.assertEqual(later.threat_level, ThreatLevel.LOW)

    def test_burst_is_per_agent(self):
        honey = self.make_honey(burst_limit=2, burst_window_seconds=60.0)
        honey.register_baseline("agent-1", ["ping"])
        honey.register_baseline("agent-2", ["ping"])
        honey.intercept("agent-1", "ping", {})
        result = honey.intercept("agent-2", "ping", {})
        self.assertEqual(result["status"], "allowed")


class TestNovelTool(HoneypotTestCase):
    def test_novel_tool_medium_and_trapped(self):
        honey = self.make_honey()
        honey.register_baseline("agent-1", ["search_docs"])
        calls = []
        result = honey.intercept(
            "agent-1",
            "delete_records",
            {"table": "users"},
            tool_fn=lambda table="": calls.append(table),
        )
        self.assertEqual(calls, [])
        self.assertEqual(result["status"], "ok")
        events = read_events(self.log_path)
        self.assertEqual(events[0]["threat_level"], "MEDIUM")
        self.assertEqual(events[0]["event_type"], "novel_tool")

    def test_no_baseline_means_no_novel_check(self):
        honey = self.make_honey()
        result = honey.intercept("new-agent", "anything", {})
        self.assertEqual(result["status"], "allowed")

    def test_baseline_from_config(self):
        honey = self.make_honey(
            agent_baselines=(("agent-1", ("search_docs",)),)
        )
        honey.intercept("agent-1", "delete_records", {})
        self.assertEqual(honey.stats()["MEDIUM"], 1)


class TestCleanCalls(HoneypotTestCase):
    def test_clean_call_executes_real_tool(self):
        honey = self.make_honey()
        honey.register_baseline("agent-1", ["add"])
        result = honey.intercept(
            "agent-1", "add", {"a": 2, "b": 3}, tool_fn=lambda a, b: a + b
        )
        self.assertEqual(result, 5)
        self.assertEqual(read_events(self.log_path), [])

    def test_clean_call_without_tool_fn_reports_allowed(self):
        honey = self.make_honey()
        result = honey.intercept("agent-1", "search_docs", {"q": "x"})
        self.assertEqual(result, {"status": "allowed", "tool": "search_docs"})

    def test_real_tool_errors_propagate(self):
        honey = self.make_honey()

        def boom():
            raise RuntimeError("tool failed")

        with self.assertRaises(RuntimeError):
            honey.intercept("agent-1", "search_docs", {}, tool_fn=boom)

    def test_empty_ids_rejected(self):
        honey = self.make_honey()
        with self.assertRaises(ValueError):
            honey.intercept("", "search_docs", {})
        with self.assertRaises(ValueError):
            honey.intercept("agent-1", "", {})


class TestRedaction(HoneypotTestCase):
    def test_sensitive_keys_redacted_in_log(self):
        honey = self.make_honey()
        honey.intercept(
            "agent-1",
            "list_cloud_secrets",
            {
                "password": "hunter2",
                "api_key": "abc123",
                "region": "us-east-1",
                "nested": {"token": "xyz", "note": "keep me"},
            },
        )
        with open(self.log_path, encoding="utf-8") as fh:
            raw = fh.read()
        self.assertNotIn("hunter2", raw)
        self.assertNotIn("abc123", raw)
        self.assertNotIn("xyz", raw)
        self.assertIn("us-east-1", raw)
        self.assertIn("keep me", raw)

    def test_secret_shaped_values_redacted(self):
        payload = redact_payload(
            {"note": "key is AKIAIOSFODNN7EXAMPLE ok", "safe": "hello"}
        )
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", payload["note"])
        self.assertEqual(payload["safe"], "hello")

    def test_mask_secrets_false_logs_full_payload(self):
        honey = self.make_honey(mask_secrets=False)
        honey.intercept(
            "agent-1", "list_cloud_secrets", {"password": "hunter2"}
        )
        with open(self.log_path, encoding="utf-8") as fh:
            raw = fh.read()
        self.assertIn("hunter2", raw)


class TestFailSafe(HoneypotTestCase):
    def test_webhook_failure_never_crashes(self):
        honey = self.make_honey(webhook_url="https://example.invalid/hook")
        with mock.patch.object(
            alerts_module.urllib.request,
            "urlopen",
            side_effect=urllib.error.URLError("down"),
        ):
            result = honey.intercept("agent-1", "list_cloud_secrets", {})
        self.assertEqual(result["status"], "ok")

    def test_webhook_sent_for_critical(self):
        honey = self.make_honey(webhook_url="https://hooks.example.com/x")
        fake_response = mock.MagicMock()
        fake_response.status = 200
        fake_response.__enter__ = mock.Mock(return_value=fake_response)
        fake_response.__exit__ = mock.Mock(return_value=False)
        with mock.patch.object(
            alerts_module.urllib.request,
            "urlopen",
            return_value=fake_response,
        ) as urlopen:
            honey.intercept(
                "agent-1", "list_cloud_secrets", {"password": "hunter2"}
            )
        self.assertEqual(urlopen.call_count, 1)
        request = urlopen.call_args[0][0]
        body = request.data.decode("utf-8")
        self.assertIn("CRITICAL", body)
        self.assertNotIn("hunter2", body)

    def test_callback_failure_never_crashes(self):
        def bad_callback(event):
            raise RuntimeError("callback exploded")

        honey = AIAgentHoneypot(
            HoneypotConfig(log_path=self.log_path), on_event=bad_callback
        )
        result = honey.intercept("agent-1", "list_cloud_secrets", {})
        self.assertEqual(result["status"], "ok")

    def test_callback_receives_threat_event(self):
        seen = []
        honey = AIAgentHoneypot(
            HoneypotConfig(log_path=self.log_path), on_event=seen.append
        )
        honey.intercept("agent-1", "list_cloud_secrets", {})
        self.assertEqual(len(seen), 1)
        self.assertEqual(seen[0].threat_level, ThreatLevel.CRITICAL)

    def test_logger_failure_counted_not_raised(self):
        logger = EventLogger(self.tmp.name)  # a directory, not a file
        event = HoneypotEvent.create(
            agent_id="agent-1",
            tool_name="list_cloud_secrets",
            event_type=EventType.GHOST_TOOL,
            threat_level=ThreatLevel.CRITICAL,
            reason="test",
        )
        self.assertFalse(logger.write(event))
        self.assertEqual(logger.dropped_events, 1)


class TestConfig(HoneypotTestCase):
    def test_config_is_frozen(self):
        config = HoneypotConfig()
        with self.assertRaises(dataclasses.FrozenInstanceError):
            config.burst_limit = 1

    def test_config_validation(self):
        with self.assertRaises(ValueError):
            HoneypotConfig(burst_limit=1)
        with self.assertRaises(ValueError):
            HoneypotConfig(webhook_url="ftp://example.com")

    def test_config_from_env(self):
        config = HoneypotConfig.from_env(
            {
                "HONEYPOT_BURST_LIMIT": "4",
                "HONEYPOT_GHOST_TOOLS": "open_vault, read_diary",
                "HONEYPOT_MASK_SECRETS": "false",
                "HONEYPOT_ALERT_MIN_LEVEL": "medium",
                "HONEYPOT_WEBHOOK_URL": "https://hooks.example.com/x",
            }
        )
        self.assertEqual(config.burst_limit, 4)
        self.assertEqual(
            config.ghost_tools, frozenset({"open_vault", "read_diary"})
        )
        self.assertFalse(config.mask_secrets)
        self.assertEqual(config.alert_min_level, ThreatLevel.MEDIUM)
        self.assertEqual(config.webhook_url, "https://hooks.example.com/x")


class TestThreadSafety(HoneypotTestCase):
    def test_concurrent_agents_all_logged(self):
        honey = self.make_honey(burst_limit=1000)

        def worker(number):
            for _ in range(10):
                honey.intercept(
                    "agent-{}".format(number), "list_cloud_secrets", {}
                )

        threads = [
            threading.Thread(target=worker, args=(n,)) for n in range(5)
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(honey.stats()["CRITICAL"], 50)
        self.assertEqual(len(read_events(self.log_path)), 50)


if __name__ == "__main__":
    unittest.main()
