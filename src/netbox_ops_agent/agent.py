from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any

from .domain import Phase
from .model import ResponsesClient
from .tools import TOOL_DEFINITIONS, ToolRuntime


AGENT_INSTRUCTIONS = """
You are a guarded incident-response agent for the pinned netbox-community/netbox-docker
stack. You must use function tools; never invent observations or shell commands.

Required order:
1. Call inspect_source.
2. Call inspect_stack to discover anomalies.
3. For an anomalous service, call get_service_logs.
4. Call inspect_stack a second time to avoid a startup/transient false positive.
5. Before any action, call record_diagnosis with evidence, recommendation, and risk.
6. Only if the policy gate accepts the diagnosis, call restart_service for netbox-worker.
7. Call inspect_stack after the action and finish only when recovery is verified.

Never request restart of netbox, postgres, redis, or redis-cache. Persistent database,
authentication, migration, or data-format failures are diagnosis-only and require manual
intervention: record them with proposed_action=manual_intervention and do not call
restart_service. If a tool refuses an action, explain the refusal and stop safely.
""".strip()


class IncidentAgent:
    def __init__(
        self,
        client: ResponsesClient,
        runtime: ToolRuntime,
        *,
        model: str = "gpt-5-mini",
        max_rounds: int = 12,
    ) -> None:
        self.client = client
        self.runtime = runtime
        self.model = model
        self.max_rounds = max_rounds

    def run(self, prompt: str) -> tuple[dict[str, Any], dict[str, Any]]:
        trace: dict[str, Any] = {
            "trace_version": 1,
            "started_at": datetime.now(timezone.utc).isoformat(),
            "model": self.model,
            "events": [],
        }
        input_data: str | list[dict[str, Any]] = prompt
        previous_response_id: str | None = None
        model_summary = ""

        for round_number in range(1, self.max_rounds + 1):
            turn = self.client.create(
                model=self.model,
                instructions=AGENT_INSTRUCTIONS,
                input_data=input_data,
                tools=TOOL_DEFINITIONS,
                previous_response_id=previous_response_id,
                tool_choice=(
                    "none"
                    if self.runtime.state.phase in {Phase.VERIFIED, Phase.BLOCKED}
                    else "required"
                ),
            )
            trace["events"].append(
                {
                    "round": round_number,
                    "type": "assistant_response",
                    "response_id": turn.response_id,
                    "tool_calls": [
                        {
                            "type": "function_call",
                            "call_id": call.call_id,
                            "name": call.name,
                            "arguments": self._trace_arguments(call.arguments),
                        }
                        for call in turn.calls
                    ],
                    "text": turn.text,
                }
            )
            if not turn.calls:
                if self.runtime.state.phase in {Phase.VERIFIED, Phase.BLOCKED}:
                    model_summary = turn.text
                else:
                    model_summary = (
                        "INCOMPLETE: the model stopped before the policy runtime reached verified. "
                        f"Model output: {turn.text}"
                    )
                    trace["events"].append(
                        {
                            "round": round_number,
                            "type": "policy_stop",
                            "phase": self.runtime.state.phase.value,
                            "reason": "model_stopped_before_verified",
                        }
                    )
                break

            tool_outputs: list[dict[str, Any]] = []
            for call in turn.calls:
                result = self.runtime.execute(call.name, call.arguments)
                tool_outputs.append(
                    {
                        "type": "function_call_output",
                        "call_id": call.call_id,
                        "output": json.dumps(result, ensure_ascii=False),
                    }
                )
                trace["events"].append(
                    {
                        "round": round_number,
                        "type": "tool_result",
                        "call_id": call.call_id,
                        "name": call.name,
                        "result": result,
                    }
                )
            input_data = tool_outputs
            previous_response_id = turn.response_id
        else:
            model_summary = f"Stopped after the {self.max_rounds}-round safety limit."

        report = self.runtime.report(model_summary)
        trace["finished_at"] = datetime.now(timezone.utc).isoformat()
        trace["report"] = report
        return report, trace

    @staticmethod
    def _trace_arguments(arguments: str) -> Any:
        try:
            return json.loads(arguments or "{}")
        except json.JSONDecodeError:
            return {"invalid_json": True, "raw": arguments}
