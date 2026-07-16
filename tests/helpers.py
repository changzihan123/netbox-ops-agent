from __future__ import annotations

import json
from importlib import resources
from typing import Any

from netbox_ops_agent.backends import FixtureBackend
from netbox_ops_agent.tools import ToolRuntime


DIAGNOSIS = {
    "service": "netbox-worker",
    "anomaly_summary": "The RQ worker remains unhealthy after a transient Redis disconnect.",
    "evidence": [
        "Two independent stack samples report an unhealthy worker.",
        "All required dependencies remain healthy.",
    ],
    "recommendation": "Restart only the worker and verify its health afterwards.",
    "proposed_action": "restart_service",
    "risk_acknowledgement": "An in-flight background job may be interrupted.",
}

MANUAL_DIAGNOSIS = {
    **DIAGNOSIS,
    "service": "postgres",
    "anomaly_summary": "PostgreSQL exited because its data directory is incompatible.",
    "evidence": [
        "Two stack samples report PostgreSQL exited and unhealthy.",
        "PostgreSQL logs report a server major-version data incompatibility.",
    ],
    "recommendation": "Stop automation and prepare a manual data compatibility recovery plan.",
    "proposed_action": "manual_intervention",
}


def load_scenario() -> dict[str, Any]:
    scenario_file = resources.files("netbox_ops_agent").joinpath(
        "data/scenarios/worker-unhealthy.json"
    )
    return json.loads(scenario_file.read_text(encoding="utf-8"))


def call(runtime: ToolRuntime, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    return runtime.execute(name, json.dumps(arguments))


def prepare_diagnosed(runtime: ToolRuntime) -> None:
    assert call(runtime, "inspect_source", {})["ok"]
    assert call(runtime, "inspect_stack", {})["ok"]
    assert call(runtime, "get_service_logs", {"service": "netbox-worker", "tail": 100})["ok"]
    assert call(runtime, "inspect_stack", {})["ok"]
    assert call(runtime, "record_diagnosis", DIAGNOSIS)["ok"]


def diagnosed_runtime(*, apply_actions: bool = True) -> ToolRuntime:
    runtime = ToolRuntime(FixtureBackend(load_scenario(), apply_actions=apply_actions))
    prepare_diagnosed(runtime)
    return runtime
