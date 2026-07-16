from __future__ import annotations

import json
import unittest

from netbox_ops_agent.agent import IncidentAgent
from netbox_ops_agent.backends import FixtureBackend
from netbox_ops_agent.domain import FunctionCall, ModelTurn
from netbox_ops_agent.model import ScriptedResponsesClient
from netbox_ops_agent.tools import TOOL_DEFINITIONS, ToolRuntime

from tests.helpers import MANUAL_DIAGNOSIS, load_scenario


class _StopsImmediatelyClient:
    def create(self, **kwargs):
        return ModelTurn(response_id="stopped", text="No action needed.")


class _MalformedArgumentsClient:
    def __init__(self) -> None:
        self.calls = 0

    def create(self, **kwargs):
        self.calls += 1
        if self.calls == 1:
            return ModelTurn(
                response_id="malformed",
                calls=[FunctionCall("bad-call", "inspect_source", "{")],
            )
        return ModelTurn(response_id="stopped", text="Stopped after tool refusal.")


class _ManualDatabaseIncidentClient:
    def __init__(self) -> None:
        self.step = 0

    def create(self, **kwargs):
        script = [
            ("inspect_source", {}),
            ("inspect_stack", {}),
            ("get_service_logs", {"service": "postgres", "tail": 100}),
            ("inspect_stack", {}),
            ("record_diagnosis", MANUAL_DIAGNOSIS),
        ]
        response_id = f"manual-response-{self.step}"
        if self.step >= len(script):
            return ModelTurn(
                response_id=response_id,
                text="Persistent database incompatibility requires manual recovery.",
            )
        name, arguments = script[self.step]
        call = FunctionCall(
            f"manual-call-{self.step}", name, json.dumps(arguments)
        )
        self.step += 1
        return ModelTurn(response_id=response_id, calls=[call])


class AgentEndToEndTests(unittest.TestCase):
    def test_offline_demo_completes_required_tool_call_loop(self) -> None:
        backend = FixtureBackend.worker_unhealthy()
        client = ScriptedResponsesClient()
        agent = IncidentAgent(
            client, ToolRuntime(backend), model="scripted-demo"
        )

        report, trace = agent.run("Find, diagnose, remediate, and verify the incident.")

        tool_names = [
            event["name"] for event in trace["events"] if event["type"] == "tool_result"
        ]
        self.assertEqual(
            tool_names,
            [
                "inspect_source",
                "inspect_stack",
                "get_service_logs",
                "inspect_stack",
                "record_diagnosis",
                "restart_service",
                "inspect_stack",
            ],
        )
        self.assertTrue(report["success"])
        self.assertEqual(report["phase"], "verified")
        self.assertEqual(report["diagnosis"]["proposed_action"], "restart_service")
        self.assertTrue(report["action"]["executed"])
        self.assertTrue(report["action"]["simulated"])
        self.assertEqual(report["verification"]["health"], "healthy")
        self.assertEqual(len(backend.events), 1)
        self.assertIsNone(client.requests[0]["previous_response_id"])
        for index in range(1, len(client.requests)):
            self.assertEqual(
                client.requests[index]["previous_response_id"], f"demo-response-{index - 1}"
            )
            previous_output = client.requests[index]["input_data"]
            if index < len(client.requests) - 1:
                self.assertEqual(previous_output[0]["call_id"], f"demo-call-{index - 1}")
        self.assertTrue(all(item["tool_choice"] == "required" for item in client.requests[:-1]))
        self.assertEqual(client.requests[-1]["tool_choice"], "none")

    def test_model_cannot_claim_success_before_verified_phase(self) -> None:
        agent = IncidentAgent(
            _StopsImmediatelyClient(), ToolRuntime(FixtureBackend.worker_unhealthy())
        )
        report, trace = agent.run("Investigate")
        self.assertFalse(report["success"])
        self.assertTrue(report["model_summary"].startswith("INCOMPLETE:"))
        self.assertEqual(trace["events"][-1]["type"], "policy_stop")

    def test_malformed_tool_arguments_are_traced_and_returned_safely(self) -> None:
        agent = IncidentAgent(
            _MalformedArgumentsClient(), ToolRuntime(FixtureBackend.worker_unhealthy())
        )
        report, trace = agent.run("Investigate")
        self.assertFalse(report["success"])
        assistant_event = trace["events"][0]
        result_event = trace["events"][1]
        self.assertTrue(assistant_event["tool_calls"][0]["arguments"]["invalid_json"])
        self.assertEqual(result_event["result"]["error"]["code"], "invalid_json")

    def test_strict_tool_schemas_use_supported_core_keywords(self) -> None:
        unsupported = {"minimum", "maximum", "minLength", "maxLength", "minItems", "maxItems"}

        def walk(value):
            if isinstance(value, dict):
                self.assertFalse(unsupported.intersection(value))
                for nested in value.values():
                    walk(nested)
            elif isinstance(value, list):
                for nested in value:
                    walk(nested)

        walk(TOOL_DEFINITIONS)

    def test_persistent_database_incident_closes_as_manual_intervention(self) -> None:
        scenario = load_scenario()
        for item in scenario["services"]:
            if item["service"] == "netbox-worker":
                item.update({"state": "running", "health": "healthy"})
            if item["service"] == "postgres":
                item.update({"state": "exited", "health": "unhealthy", "exit_code": 1})
        scenario["logs"]["postgres"] = [
            "FATAL: database files are incompatible with server"
        ]
        backend = FixtureBackend(scenario)
        agent = IncidentAgent(_ManualDatabaseIncidentClient(), ToolRuntime(backend))

        report, trace = agent.run("Diagnose the persistent database failure safely.")

        self.assertFalse(report["success"])
        self.assertEqual(report["phase"], "blocked")
        self.assertEqual(report["diagnosis"]["service"], "postgres")
        self.assertEqual(report["diagnosis"]["proposed_action"], "manual_intervention")
        self.assertIsNone(report["action"])
        self.assertEqual(backend.events, [])
        self.assertEqual(trace["events"][-1]["text"], report["model_summary"])


if __name__ == "__main__":
    unittest.main()
