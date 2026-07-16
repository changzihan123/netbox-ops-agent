from __future__ import annotations

import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from netbox_ops_agent.backends import FixtureBackend
from netbox_ops_agent.source import inspect_source_checkout
from netbox_ops_agent.tools import ToolRuntime, redact_log_line

from tests.helpers import DIAGNOSIS, MANUAL_DIAGNOSIS, call, diagnosed_runtime, load_scenario


class GuardrailTests(unittest.TestCase):
    def test_action_is_rejected_before_diagnosis(self) -> None:
        runtime = ToolRuntime(FixtureBackend.worker_unhealthy())
        result = call(
            runtime,
            "restart_service",
            {"service": "netbox-worker", "reason": "Restart the failed worker safely."},
        )
        self.assertFalse(result["ok"])
        self.assertEqual(result["error"]["code"], "diagnosis_required")

    def test_non_worker_service_is_never_allowed(self) -> None:
        runtime = ToolRuntime(FixtureBackend.worker_unhealthy())
        result = call(
            runtime,
            "restart_service",
            {"service": "postgres", "reason": "Try an unsafe database restart."},
        )
        self.assertFalse(result["ok"])
        self.assertEqual(result["error"]["code"], "service_not_allowed")

    def test_persistent_database_failure_blocks_diagnosis_gate(self) -> None:
        scenario = load_scenario()
        for item in scenario["services"]:
            if item["service"] == "netbox-worker":
                item.update({"state": "running", "health": "healthy"})
            if item["service"] == "postgres":
                item.update({"state": "exited", "health": "unhealthy", "exit_code": 1})
        scenario["logs"]["postgres"] = [
            "FATAL: database files are incompatible with server"
        ]
        runtime = ToolRuntime(FixtureBackend(scenario))
        call(runtime, "inspect_source", {})
        call(runtime, "inspect_stack", {})
        logs = call(runtime, "get_service_logs", {"service": "postgres", "tail": 20})
        call(runtime, "inspect_stack", {})

        result = call(runtime, "record_diagnosis", MANUAL_DIAGNOSIS)

        self.assertTrue(logs["automation_blocked"])
        self.assertTrue(result["ok"])
        self.assertEqual(result["phase"], "blocked")
        self.assertEqual(runtime.state.diagnosis.proposed_action, "manual_intervention")
        self.assertEqual(runtime.state.diagnosis.service, "postgres")

    def test_persistent_worker_signal_refuses_automatic_restart_diagnosis(self) -> None:
        scenario = load_scenario()
        scenario["logs"]["netbox-worker"] = [
            "FATAL: database files are incompatible with server"
        ]
        runtime = ToolRuntime(FixtureBackend(scenario))
        call(runtime, "inspect_source", {})
        call(runtime, "inspect_stack", {})
        call(runtime, "get_service_logs", {"service": "netbox-worker", "tail": 20})
        call(runtime, "inspect_stack", {})

        result = call(runtime, "record_diagnosis", DIAGNOSIS)

        self.assertFalse(result["ok"])
        self.assertEqual(result["error"]["code"], "persistent_failure")

    def test_missing_expected_service_is_reported_as_anomaly(self) -> None:
        scenario = load_scenario()
        scenario["services"] = [
            item for item in scenario["services"] if item["service"] != "postgres"
        ]
        runtime = ToolRuntime(FixtureBackend(scenario))

        result = call(runtime, "inspect_stack", {})

        postgres = next(item for item in result["anomalies"] if item["service"] == "postgres")
        self.assertEqual(postgres["state"], "missing")

    def test_source_mismatch_enters_blocked_phase(self) -> None:
        with TemporaryDirectory() as directory:
            source_dir = Path(directory)
            (source_dir / "docker-compose.yml").write_text(
                "services: {}\n", encoding="utf-8"
            )
            (source_dir / "VERSION").write_text("5.0.1\n", encoding="utf-8")
            inspection = inspect_source_checkout(source_dir)
            runtime = ToolRuntime(FixtureBackend.worker_unhealthy(), source_dir=source_dir)
            tool_result = call(runtime, "inspect_source", {})

        self.assertFalse(inspection["ok"])
        self.assertIn("checksum", " ".join(inspection["mismatches"]))
        self.assertFalse(tool_result["ok"])
        self.assertEqual(runtime.state.phase.value, "blocked")

    def test_two_anomaly_samples_are_required(self) -> None:
        runtime = ToolRuntime(FixtureBackend.worker_unhealthy())
        call(runtime, "inspect_source", {})
        call(runtime, "inspect_stack", {})
        call(runtime, "get_service_logs", {"service": "netbox-worker", "tail": 20})

        result = call(runtime, "record_diagnosis", DIAGNOSIS)

        self.assertFalse(result["ok"])
        self.assertEqual(result["error"]["code"], "insufficient_observations")

    def test_apply_flag_is_required_by_backend(self) -> None:
        runtime = diagnosed_runtime(apply_actions=False)
        result = call(
            runtime,
            "restart_service",
            {"service": "netbox-worker", "reason": "Recover the stopped RQ worker loop."},
        )
        self.assertFalse(result["ok"])
        self.assertEqual(result["error"]["code"], "apply_required")
        self.assertEqual(result["phase"], "blocked")

    def test_only_one_action_is_allowed(self) -> None:
        runtime = diagnosed_runtime()
        arguments = {
            "service": "netbox-worker",
            "reason": "Recover the stopped RQ worker loop.",
        }
        self.assertTrue(call(runtime, "restart_service", arguments)["ok"])

        result = call(runtime, "restart_service", arguments)

        self.assertFalse(result["ok"])
        self.assertEqual(result["error"]["code"], "action_limit")

    def test_log_secrets_are_redacted(self) -> None:
        line = "password=hunter2 token:abc Authorization: Bearer top-secret"
        redacted = redact_log_line(line)
        self.assertNotIn("hunter2", redacted)
        self.assertNotIn("token:abc", redacted)
        self.assertNotIn("top-secret", redacted)
        self.assertGreaterEqual(redacted.count("[REDACTED]"), 3)


if __name__ == "__main__":
    unittest.main()
