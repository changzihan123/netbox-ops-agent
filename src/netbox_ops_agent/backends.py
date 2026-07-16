from __future__ import annotations

import copy
import json
import shutil
import subprocess
from datetime import datetime, timezone
from importlib import resources
from pathlib import Path
from typing import Any, Protocol


class OperationsBackend(Protocol):
    source_dir: Path | None
    verification_timeout_seconds: float
    verification_poll_seconds: float

    def inspect_stack(self) -> list[dict[str, Any]]: ...

    def get_service_logs(self, service: str, tail: int) -> list[str]: ...

    def restart_service(self, service: str) -> dict[str, Any]: ...


class FixtureBackend:
    verification_timeout_seconds = 0.0
    verification_poll_seconds = 0.0

    def __init__(self, scenario: dict[str, Any], *, apply_actions: bool = True) -> None:
        self.source_dir: Path | None = None
        self._scenario = copy.deepcopy(scenario)
        self._services = self._scenario["services"]
        self._apply_actions = apply_actions
        self.events: list[dict[str, Any]] = []

    @classmethod
    def worker_unhealthy(cls, *, apply_actions: bool = True) -> "FixtureBackend":
        scenario_file = resources.files("netbox_ops_agent").joinpath(
            "data/scenarios/worker-unhealthy.json"
        )
        scenario = json.loads(scenario_file.read_text(encoding="utf-8"))
        return cls(scenario, apply_actions=apply_actions)

    def inspect_stack(self) -> list[dict[str, Any]]:
        return copy.deepcopy(self._services)

    def get_service_logs(self, service: str, tail: int) -> list[str]:
        return list(self._scenario.get("logs", {}).get(service, []))[-tail:]

    def restart_service(self, service: str) -> dict[str, Any]:
        if not self._apply_actions:
            return {
                "ok": False,
                "executed": False,
                "error": "apply_required",
                "message": "Action was proposed but fixture apply mode is disabled.",
            }
        transition = self._scenario.get("restart_transition", {}).get(service)
        if not transition:
            return {
                "ok": False,
                "executed": False,
                "error": "unsupported_fixture_action",
            }
        before = next(item for item in self._services if item["service"] == service).copy()
        for index, current in enumerate(self._services):
            if current["service"] == service:
                self._services[index] = {"service": service, **copy.deepcopy(transition)}
                break
        event = {
            "action": "restart_service",
            "service": service,
            "executed": True,
            "simulated": True,
            "before": before,
            "after": next(item for item in self._services if item["service"] == service).copy(),
        }
        self.events.append(event)
        return {"ok": True, **event}


class DockerComposeBackend:
    verification_timeout_seconds = 30.0
    verification_poll_seconds = 2.0

    def __init__(self, project_dir: Path, *, apply_actions: bool = False) -> None:
        self.source_dir = project_dir.resolve()
        if not (self.source_dir / "docker-compose.yml").is_file():
            raise ValueError(f"{self.source_dir} is not a netbox-docker checkout")
        docker = shutil.which("docker")
        if not docker:
            raise RuntimeError("docker executable was not found on PATH")
        self._docker = docker
        self._apply_actions = apply_actions

    def _run(self, args: list[str], *, timeout: int = 60) -> subprocess.CompletedProcess[str]:
        completed = subprocess.run(
            [self._docker, *args],
            cwd=self.source_dir,
            check=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            shell=False,
        )
        if completed.returncode != 0:
            stderr = completed.stderr.strip()[-1000:]
            raise RuntimeError(f"docker command failed ({completed.returncode}): {stderr}")
        return completed

    @staticmethod
    def parse_compose_ps(output: str) -> list[dict[str, Any]]:
        stripped = output.strip()
        if not stripped:
            return []
        raw_items = json.loads(stripped) if stripped.startswith("[") else [
            json.loads(line) for line in stripped.splitlines() if line.strip()
        ]
        services: list[dict[str, Any]] = []
        for item in raw_items:
            services.append(
                {
                    "service": item.get("Service") or item.get("Name"),
                    "container_id": item.get("ID"),
                    "state": str(item.get("State", "unknown")).lower(),
                    "health": str(item.get("Health", "unknown") or "unknown").lower(),
                    "exit_code": int(item.get("ExitCode") or 0),
                    "uptime_seconds": 0,
                }
            )
        return services

    @staticmethod
    def _uptime_seconds(started_at: str | None) -> int:
        if not started_at or started_at.startswith("0001-"):
            return 0
        normalized = started_at.replace("Z", "+00:00")
        try:
            started = datetime.fromisoformat(normalized)
        except ValueError:
            return 0
        return max(0, int((datetime.now(timezone.utc) - started).total_seconds()))

    def inspect_stack(self) -> list[dict[str, Any]]:
        output = self._run(["compose", "ps", "--all", "--format", "json"]).stdout
        services = self.parse_compose_ps(output)
        for service in services:
            container_id = service.get("container_id")
            if not container_id:
                continue
            try:
                state_output = self._run(
                    ["inspect", container_id, "--format", "{{json .State}}"], timeout=20
                ).stdout
                state = json.loads(state_output)
            except (RuntimeError, json.JSONDecodeError):
                continue
            service["uptime_seconds"] = self._uptime_seconds(state.get("StartedAt"))
            if state.get("Health", {}).get("Status"):
                service["health"] = state["Health"]["Status"].lower()
        return services

    def get_service_logs(self, service: str, tail: int) -> list[str]:
        output = self._run(
            ["compose", "logs", "--no-color", "--tail", str(tail), service], timeout=30
        ).stdout
        return output.splitlines()

    def restart_service(self, service: str) -> dict[str, Any]:
        if not self._apply_actions:
            return {
                "ok": False,
                "executed": False,
                "error": "apply_required",
                "message": "Re-run with --apply to authorize docker compose restart netbox-worker.",
            }
        self._run(["compose", "restart", service], timeout=90)
        return {
            "ok": True,
            "executed": True,
            "simulated": False,
            "action": "restart_service",
            "service": service,
        }
