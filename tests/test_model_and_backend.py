from __future__ import annotations

import json
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from netbox_ops_agent.backends import DockerComposeBackend
from netbox_ops_agent.model import OpenAIResponsesClient, parse_response_payload


class _FakeHTTPResponse:
    def __init__(self, payload: dict) -> None:
        self._payload = payload

    def __enter__(self) -> "_FakeHTTPResponse":
        return self

    def __exit__(self, exc_type, exc, traceback) -> None:
        return None

    def read(self) -> bytes:
        return json.dumps(self._payload).encode("utf-8")


class ResponsesContractTests(unittest.TestCase):
    def test_missing_response_id_is_rejected(self) -> None:
        with self.assertRaisesRegex(ValueError, "response id"):
            parse_response_payload({"output": []})

    def test_incomplete_response_is_rejected(self) -> None:
        with self.assertRaisesRegex(RuntimeError, "non-completed"):
            parse_response_payload(
                {
                    "id": "resp_incomplete",
                    "status": "incomplete",
                    "incomplete_details": {"reason": "max_output_tokens"},
                    "output": [],
                }
            )

    def test_function_call_and_output_text_are_parsed(self) -> None:
        turn = parse_response_payload(
            {
                "id": "resp_123",
                "output": [
                    {
                        "type": "function_call",
                        "call_id": "call_123",
                        "name": "inspect_stack",
                        "arguments": "{}",
                    },
                    {
                        "type": "message",
                        "content": [{"type": "output_text", "text": "done"}],
                    },
                ],
            }
        )
        self.assertEqual(turn.response_id, "resp_123")
        self.assertEqual(turn.calls[0].name, "inspect_stack")
        self.assertEqual(turn.text, "done")

    def test_client_sends_responses_function_output_contract(self) -> None:
        captured_request = None

        def fake_urlopen(request, timeout):
            nonlocal captured_request
            captured_request = request
            return _FakeHTTPResponse({"id": "resp_next", "output": []})

        client = OpenAIResponsesClient("test-key", max_retries=0)
        function_output = [
            {
                "type": "function_call_output",
                "call_id": "call_123",
                "output": json.dumps({"ok": True}),
            }
        ]
        tools = [
            {
                "type": "function",
                "name": "inspect_stack",
                "parameters": {
                    "type": "object",
                    "properties": {},
                    "required": [],
                    "additionalProperties": False,
                },
                "strict": True,
            }
        ]

        with patch("urllib.request.urlopen", side_effect=fake_urlopen):
            client.create(
                model="test-model",
                instructions="Use tools.",
                input_data=function_output,
                tools=tools,
                previous_response_id="resp_123",
                tool_choice="required",
            )

        self.assertIsNotNone(captured_request)
        body = json.loads(captured_request.data.decode("utf-8"))
        self.assertEqual(body["input"], function_output)
        self.assertEqual(body["previous_response_id"], "resp_123")
        self.assertEqual(body["tools"][0]["type"], "function")
        self.assertEqual(body["tools"][0]["name"], "inspect_stack")
        self.assertFalse(body["parallel_tool_calls"])
        self.assertEqual(body["tool_choice"], "required")
        self.assertEqual(captured_request.get_header("Authorization"), "Bearer test-key")

    def test_compose_ps_parser_accepts_json_lines(self) -> None:
        output = "\n".join(
            [
                json.dumps(
                    {
                        "ID": "one",
                        "Service": "netbox",
                        "State": "running",
                        "Health": "healthy",
                        "ExitCode": 0,
                    }
                ),
                json.dumps(
                    {
                        "ID": "two",
                        "Service": "netbox-worker",
                        "State": "running",
                        "Health": "unhealthy",
                        "ExitCode": 0,
                    }
                ),
            ]
        )
        services = DockerComposeBackend.parse_compose_ps(output)
        self.assertEqual([item["service"] for item in services], ["netbox", "netbox-worker"])
        self.assertEqual(services[1]["health"], "unhealthy")

    def test_live_backend_requests_stopped_containers(self) -> None:
        backend = object.__new__(DockerComposeBackend)
        calls = []

        def fake_run(args, timeout=60):
            calls.append(args)
            return SimpleNamespace(stdout="[]")

        backend._run = fake_run
        self.assertEqual(backend.inspect_stack(), [])
        self.assertEqual(calls[0], ["compose", "ps", "--all", "--format", "json"])


if __name__ == "__main__":
    unittest.main()
