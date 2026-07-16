from __future__ import annotations

import json
import time
import urllib.error
import urllib.request
from typing import Any, Protocol

from .domain import FunctionCall, ModelTurn


class ResponsesClient(Protocol):
    def create(
        self,
        *,
        model: str,
        instructions: str,
        input_data: str | list[dict[str, Any]],
        tools: list[dict[str, Any]],
        previous_response_id: str | None,
        tool_choice: str,
    ) -> ModelTurn: ...


def parse_response_payload(payload: dict[str, Any]) -> ModelTurn:
    response_id = payload.get("id")
    if not isinstance(response_id, str) or not response_id:
        raise ValueError("Responses API payload is missing a valid response id")
    status = payload.get("status")
    if status not in (None, "completed"):
        details = payload.get("error") or payload.get("incomplete_details") or status
        raise RuntimeError(f"Responses API returned non-completed status {status}: {details}")
    if not isinstance(payload.get("output"), list):
        raise ValueError("Responses API payload is missing an output array")
    calls: list[FunctionCall] = []
    text_parts: list[str] = []
    for item in payload.get("output", []):
        if item.get("type") == "function_call":
            if item.get("status") not in (None, "completed"):
                raise RuntimeError("Responses API returned an incomplete function call item")
            if not all(isinstance(item.get(field), str) for field in ("call_id", "name")):
                raise ValueError("Function call item is missing call_id or name")
            if not isinstance(item.get("arguments", "{}"), str):
                raise ValueError("Function call arguments must be a JSON string")
            calls.append(
                FunctionCall(
                    call_id=item["call_id"],
                    name=item["name"],
                    arguments=item.get("arguments", "{}"),
                )
            )
        elif item.get("type") == "message":
            for content in item.get("content", []):
                if content.get("type") == "output_text":
                    text_parts.append(content.get("text", ""))
    return ModelTurn(
        response_id=response_id,
        calls=calls,
        text="\n".join(part for part in text_parts if part),
    )


class OpenAIResponsesClient:
    """Small standard-library client for the OpenAI Responses API."""

    def __init__(
        self,
        api_key: str,
        *,
        base_url: str = "https://api.openai.com/v1",
        timeout_seconds: int = 90,
        max_retries: int = 2,
    ) -> None:
        if not api_key:
            raise ValueError("OPENAI_API_KEY is required for real model mode")
        self._api_key = api_key
        self._url = f"{base_url.rstrip('/')}/responses"
        self._timeout_seconds = timeout_seconds
        self._max_retries = max_retries

    def create(
        self,
        *,
        model: str,
        instructions: str,
        input_data: str | list[dict[str, Any]],
        tools: list[dict[str, Any]],
        previous_response_id: str | None,
        tool_choice: str,
    ) -> ModelTurn:
        body: dict[str, Any] = {
            "model": model,
            "instructions": instructions,
            "input": input_data,
            "tools": tools,
            "parallel_tool_calls": False,
            "tool_choice": tool_choice,
        }
        if previous_response_id:
            body["previous_response_id"] = previous_response_id

        encoded = json.dumps(body).encode("utf-8")
        request = urllib.request.Request(
            self._url,
            data=encoded,
            headers={
                "Authorization": f"Bearer {self._api_key}",
                "Content-Type": "application/json",
            },
            method="POST",
        )

        for attempt in range(self._max_retries + 1):
            try:
                with urllib.request.urlopen(request, timeout=self._timeout_seconds) as response:
                    payload = json.loads(response.read().decode("utf-8"))
                return parse_response_payload(payload)
            except urllib.error.HTTPError as exc:
                error_body = exc.read().decode("utf-8", errors="replace")[:500]
                retryable = exc.code == 429 or exc.code >= 500
                if retryable and attempt < self._max_retries:
                    time.sleep(2**attempt)
                    continue
                raise RuntimeError(f"Responses API returned HTTP {exc.code}: {error_body}") from exc
            except urllib.error.URLError as exc:
                if attempt < self._max_retries:
                    time.sleep(2**attempt)
                    continue
                raise RuntimeError(f"Responses API request failed: {exc.reason}") from exc
        raise AssertionError("unreachable")


class ScriptedResponsesClient:
    """Deterministic function-call producer for the offline end-to-end demo."""

    def __init__(self) -> None:
        self._step = 0
        self.requests: list[dict[str, Any]] = []

    def create(
        self,
        *,
        model: str,
        instructions: str,
        input_data: str | list[dict[str, Any]],
        tools: list[dict[str, Any]],
        previous_response_id: str | None,
        tool_choice: str,
    ) -> ModelTurn:
        self.requests.append(
            {
                "input_data": input_data,
                "previous_response_id": previous_response_id,
                "tool_choice": tool_choice,
            }
        )
        if isinstance(input_data, list):
            for item in input_data:
                if item.get("type") != "function_call_output":
                    continue
                result = json.loads(item["output"])
                if not result.get("ok", False):
                    return ModelTurn(
                        response_id=f"demo-response-{self._step}",
                        text=f"Tool execution stopped safely: {result.get('error')}",
                    )

        script: list[tuple[str, dict[str, Any]]] = [
            ("inspect_source", {}),
            ("inspect_stack", {}),
            ("get_service_logs", {"service": "netbox-worker", "tail": 100}),
            ("inspect_stack", {}),
            (
                "record_diagnosis",
                {
                    "service": "netbox-worker",
                    "anomaly_summary": (
                        "The RQ worker remains unhealthy after a transient Redis disconnect."
                    ),
                    "evidence": [
                        "Two stack samples show netbox-worker unhealthy after its start period.",
                        "NetBox, PostgreSQL, Redis, and Redis cache are healthy.",
                        (
                            "Worker logs show a transient Redis connection reset and no "
                            "persistent blocker."
                        ),
                    ],
                    "recommendation": "Restart only netbox-worker, then verify its health.",
                    "proposed_action": "restart_service",
                    "risk_acknowledgement": "An in-flight background job may be interrupted.",
                },
            ),
            (
                "restart_service",
                {
                    "service": "netbox-worker",
                    "reason": (
                        "Recover the stopped RQ worker loop after transient dependency recovery."
                    ),
                },
            ),
            ("inspect_stack", {}),
        ]

        response_id = f"demo-response-{self._step}"
        if self._step >= len(script):
            return ModelTurn(
                response_id=response_id,
                text="The worker anomaly was diagnosed, remediated, and verified as healthy.",
            )

        name, arguments = script[self._step]
        call = FunctionCall(
            call_id=f"demo-call-{self._step}",
            name=name,
            arguments=json.dumps(arguments),
        )
        self._step += 1
        return ModelTurn(response_id=response_id, calls=[call])
