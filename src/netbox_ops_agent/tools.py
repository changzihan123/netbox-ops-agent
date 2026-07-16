from __future__ import annotations

import json
import re
import time
from pathlib import Path
from typing import Any, Callable

from .backends import OperationsBackend
from .domain import Diagnosis, IncidentState, Phase
from .source import inspect_source_checkout, load_stack_facts


class ToolPolicyError(RuntimeError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def _object_schema(properties: dict[str, Any], required: list[str]) -> dict[str, Any]:
    return {
        "type": "object",
        "properties": properties,
        "required": required,
        "additionalProperties": False,
    }


TOOL_DEFINITIONS: list[dict[str, Any]] = [
    {
        "type": "function",
        "name": "inspect_source",
        "description": (
            "Inspect pinned netbox-docker source facts or verify them against a live checkout. "
            "Call this before interpreting runtime symptoms."
        ),
        "parameters": _object_schema({}, []),
        "strict": True,
    },
    {
        "type": "function",
        "name": "inspect_stack",
        "description": (
            "Return normalized Docker Compose service state, health, exit code, and uptime. "
            "Use it to detect an anomaly and again after any action to verify recovery."
        ),
        "parameters": _object_schema({}, []),
        "strict": True,
    },
    {
        "type": "function",
        "name": "get_service_logs",
        "description": "Read a bounded, redacted log tail for one known netbox-docker service.",
        "parameters": _object_schema(
            {
                "service": {
                    "type": "string",
                    "enum": ["netbox", "netbox-worker", "postgres", "redis", "redis-cache"],
                },
                "tail": {"type": "integer"},
            },
            ["service", "tail"],
        ),
        "strict": True,
    },
    {
        "type": "function",
        "name": "record_diagnosis",
        "description": (
            "Record the anomaly, evidence, recommendation, proposed action, and risk before "
            "remediation. This is a required state transition, not a free-form note."
        ),
        "parameters": _object_schema(
            {
                "service": {
                    "type": "string",
                    "enum": ["netbox", "netbox-worker", "postgres", "redis", "redis-cache"],
                },
                "anomaly_summary": {"type": "string"},
                "evidence": {
                    "type": "array",
                    "items": {"type": "string"},
                },
                "recommendation": {"type": "string"},
                "proposed_action": {
                    "type": "string",
                    "enum": ["restart_service", "manual_intervention"],
                },
                "risk_acknowledgement": {"type": "string"},
            },
            [
                "service",
                "anomaly_summary",
                "evidence",
                "recommendation",
                "proposed_action",
                "risk_acknowledgement",
            ],
        ),
        "strict": True,
    },
    {
        "type": "function",
        "name": "restart_service",
        "description": (
            "Restart only the allowlisted netbox-worker after the diagnosis gate passes. "
            "This never accepts shell text and can run at most once per incident."
        ),
        "parameters": _object_schema(
            {
                "service": {"type": "string", "enum": ["netbox-worker"]},
                "reason": {"type": "string"},
            },
            ["service", "reason"],
        ),
        "strict": True,
    },
]


_KEY_VALUE_SECRET = re.compile(
    r"(?i)(password|token|secret|api[_-]?key)(\s*[=:]\s*)([^\s,;]+)"
)
_BEARER_SECRET = re.compile(r"(?i)(authorization:\s*bearer\s+)([^\s]+)")


def redact_log_line(line: str) -> str:
    redacted = _KEY_VALUE_SECRET.sub(
        lambda match: f"{match.group(1)}{match.group(2)}[REDACTED]", line
    )
    return _BEARER_SECRET.sub(lambda match: f"{match.group(1)}[REDACTED]", redacted)


class ToolRuntime:
    def __init__(self, backend: OperationsBackend, *, source_dir: Path | None = None) -> None:
        self.backend = backend
        self.source_dir = source_dir if source_dir is not None else backend.source_dir
        self.facts = load_stack_facts()
        self.policy = self.facts["automation_policy"]
        self.state = IncidentState()
        self._handlers: dict[str, Callable[[dict[str, Any]], dict[str, Any]]] = {
            "inspect_source": self._inspect_source,
            "inspect_stack": self._inspect_stack,
            "get_service_logs": self._get_service_logs,
            "record_diagnosis": self._record_diagnosis,
            "restart_service": self._restart_service,
        }

    def execute(self, name: str, arguments_json: str) -> dict[str, Any]:
        try:
            arguments = json.loads(arguments_json or "{}")
            if not isinstance(arguments, dict):
                raise ToolPolicyError("invalid_arguments", "Tool arguments must be a JSON object")
            handler = self._handlers.get(name)
            if handler is None:
                raise ToolPolicyError("unknown_tool", f"Unknown tool: {name}")
            return handler(arguments)
        except json.JSONDecodeError as exc:
            return self._error("invalid_json", f"Invalid tool arguments: {exc.msg}")
        except ToolPolicyError as exc:
            return self._error(exc.code, str(exc))
        except Exception as exc:  # Tool failures are returned to the model, not hidden.
            return self._error("tool_execution_failed", str(exc))

    @staticmethod
    def _error(code: str, message: str) -> dict[str, Any]:
        return {"ok": False, "error": {"code": code, "message": message}}

    @staticmethod
    def _require_exact_keys(arguments: dict[str, Any], keys: set[str]) -> None:
        if set(arguments) != keys:
            raise ToolPolicyError(
                "invalid_arguments", f"Expected arguments {sorted(keys)}, got {sorted(arguments)}"
            )

    def _inspect_source(self, arguments: dict[str, Any]) -> dict[str, Any]:
        self._require_exact_keys(arguments, set())
        result = inspect_source_checkout(self.source_dir)
        if result.get("ok"):
            self.state.source_inspected = True
        else:
            self.state.phase = Phase.BLOCKED
            mismatches = result.get("mismatches") or [result.get("error", "source mismatch")]
            self.state.blocked_reason = f"Pinned source verification failed: {mismatches}"
            result["phase"] = self.state.phase.value
        return result

    @staticmethod
    def _is_anomalous(service: dict[str, Any]) -> bool:
        return service.get("health") == "unhealthy" or service.get("state") != "running"

    def _include_missing_services(self, services: list[dict[str, Any]]) -> list[dict[str, Any]]:
        by_name = {item.get("service"): item for item in services if item.get("service")}
        normalized: list[dict[str, Any]] = []
        for name in self.facts["services"]:
            normalized.append(
                by_name.pop(
                    name,
                    {
                        "service": name,
                        "state": "missing",
                        "health": "unknown",
                        "exit_code": None,
                        "uptime_seconds": 0,
                    },
                )
            )
        normalized.extend(by_name.values())
        return normalized

    def _inspect_stack(self, arguments: dict[str, Any]) -> dict[str, Any]:
        self._require_exact_keys(arguments, set())
        services = self._include_missing_services(self.backend.inspect_stack())
        poll_count = 1
        if self.state.phase == Phase.REMEDIATED:
            timeout = max(0.0, float(self.backend.verification_timeout_seconds))
            interval = max(0.0, float(self.backend.verification_poll_seconds))
            deadline = time.monotonic() + timeout
            worker = next(
                (item for item in services if item.get("service") == "netbox-worker"), None
            )
            while (
                worker
                and not (worker.get("state") == "running" and worker.get("health") == "healthy")
                and time.monotonic() < deadline
            ):
                time.sleep(min(interval, max(0.0, deadline - time.monotonic())))
                services = self._include_missing_services(self.backend.inspect_stack())
                poll_count += 1
                worker = next(
                    (item for item in services if item.get("service") == "netbox-worker"), None
                )
        self.state.status_samples.append(services)
        anomalies = [item for item in services if self._is_anomalous(item)]

        if self.state.phase == Phase.REMEDIATED:
            worker = next(
                (item for item in services if item.get("service") == "netbox-worker"), None
            )
            if worker and worker.get("state") == "running" and worker.get("health") == "healthy":
                self.state.phase = Phase.VERIFIED
                self.state.verification = {
                    "service": "netbox-worker",
                    "state": worker["state"],
                    "health": worker["health"],
                    "sample_number": len(self.state.status_samples),
                }

        return {
            "ok": True,
            "sample_number": len(self.state.status_samples),
            "poll_count": poll_count,
            "services": services,
            "anomalies": anomalies,
            "phase": self.state.phase.value,
        }

    def _get_service_logs(self, arguments: dict[str, Any]) -> dict[str, Any]:
        self._require_exact_keys(arguments, {"service", "tail"})
        service = arguments["service"]
        tail = arguments["tail"]
        if service not in self.facts["services"]:
            raise ToolPolicyError("service_not_allowed", f"Unknown service: {service}")
        if not isinstance(tail, int) or isinstance(tail, bool) or not 1 <= tail <= 200:
            raise ToolPolicyError("invalid_tail", "tail must be an integer between 1 and 200")

        lines = [redact_log_line(line) for line in self.backend.get_service_logs(service, tail)]
        combined = "\n".join(lines).lower()
        blockers = [
            marker for marker in self.policy["persistent_blockers"] if marker.lower() in combined
        ]
        transient_signals = [
            marker
            for marker in ["connectionerror", "connection reset", "connection refused"]
            if marker in combined
        ]
        self.state.logs_inspected.add(service)
        self.state.blockers_by_service[service] = blockers
        self.state.persistent_blockers = sorted(set(self.state.persistent_blockers + blockers))
        return {
            "ok": True,
            "service": service,
            "lines": lines,
            "persistent_blockers": blockers,
            "transient_signals": transient_signals,
            "automation_blocked": bool(blockers),
        }

    def _record_diagnosis(self, arguments: dict[str, Any]) -> dict[str, Any]:
        expected = {
            "service",
            "anomaly_summary",
            "evidence",
            "recommendation",
            "proposed_action",
            "risk_acknowledgement",
        }
        self._require_exact_keys(arguments, expected)
        if self.state.phase != Phase.DISCOVERY or self.state.diagnosis is not None:
            raise ToolPolicyError("invalid_phase", "A diagnosis has already been recorded")
        if not self.state.source_inspected:
            raise ToolPolicyError(
                "source_not_inspected", "inspect_source must run before diagnosis"
            )
        service = arguments["service"]
        if service not in self.facts["services"]:
            raise ToolPolicyError("service_not_allowed", f"Unknown service: {service}")
        supported_actions = {self.policy["allowed_action"], "manual_intervention"}
        if arguments["proposed_action"] not in supported_actions:
            raise ToolPolicyError("action_not_allowed", "Unsupported proposed action")
        if not isinstance(arguments["evidence"], list) or not 2 <= len(arguments["evidence"]) <= 8:
            raise ToolPolicyError(
                "insufficient_evidence", "Between two and eight evidence items are required"
            )
        text_fields = [
            "anomaly_summary",
            "recommendation",
            "risk_acknowledgement",
        ]
        if any(
            not isinstance(arguments[field], str) or len(arguments[field].strip()) < 10
            for field in text_fields
        ):
            raise ToolPolicyError("invalid_diagnosis", "Diagnosis text fields must be concrete")
        if any(not isinstance(item, str) or not item.strip() for item in arguments["evidence"]):
            raise ToolPolicyError("invalid_diagnosis", "Evidence entries must be non-empty strings")

        latest = self.state.latest_services()
        target_samples = self.state.service_samples(service)
        target_anomalies = [item for item in target_samples if self._is_anomalous(item)]
        if arguments["proposed_action"] == "manual_intervention":
            if service not in self.state.logs_inspected:
                raise ToolPolicyError(
                    "logs_not_inspected", f"{service} logs must be inspected first"
                )
            service_blockers = self.state.blockers_by_service.get(service, [])
            if not target_anomalies and not service_blockers:
                raise ToolPolicyError(
                    "anomaly_not_observed", f"No anomaly was observed for {service}"
                )
            diagnosis = Diagnosis(**arguments)
            self.state.diagnosis = diagnosis
            self.state.phase = Phase.BLOCKED
            reasons = service_blockers or [
                f"{service} is {latest.get(service, {}).get('state', 'missing')}"
            ]
            self.state.blocked_reason = f"Manual intervention required: {reasons}"
            return {
                "ok": True,
                "phase": self.state.phase.value,
                "diagnosis": diagnosis.as_dict(),
                "policy_decision": "manual_intervention_only",
                "blockers": reasons,
            }

        if service != self.policy["allowed_service"]:
            raise ToolPolicyError(
                "service_not_allowed", "Only netbox-worker is eligible for automatic remediation"
            )
        worker_samples = self.state.service_samples("netbox-worker")
        anomalous_samples = [item for item in worker_samples if self._is_anomalous(item)]
        required_samples = self.policy["minimum_unhealthy_observations"]
        if len(anomalous_samples) < required_samples:
            raise ToolPolicyError(
                "insufficient_observations",
                f"Need {required_samples} unhealthy worker observations before diagnosis",
            )
        worker = latest.get("netbox-worker", {})
        if worker.get("state") == "missing":
            raise ToolPolicyError(
                "worker_missing", "A missing worker requires manual intervention, not restart"
            )
        if worker.get("uptime_seconds", 0) < self.policy["minimum_worker_uptime_seconds"]:
            raise ToolPolicyError("inside_start_period", "Worker has not passed its start period")
        unhealthy_dependencies = [
            name
            for name in self.policy["required_healthy_dependencies"]
            if latest.get(name, {}).get("state") != "running"
            or latest.get(name, {}).get("health") != "healthy"
        ]
        if unhealthy_dependencies:
            raise ToolPolicyError(
                "dependency_unhealthy",
                "Refusing worker restart while dependencies are unhealthy: "
                f"{unhealthy_dependencies}",
            )
        if "netbox-worker" not in self.state.logs_inspected:
            raise ToolPolicyError("logs_not_inspected", "Worker logs must be inspected first")
        if self.state.persistent_blockers:
            raise ToolPolicyError(
                "persistent_failure",
                "Persistent failures require proposed_action=manual_intervention",
            )
        diagnosis = Diagnosis(**arguments)
        self.state.diagnosis = diagnosis
        self.state.phase = Phase.DIAGNOSED
        return {
            "ok": True,
            "phase": self.state.phase.value,
            "diagnosis": diagnosis.as_dict(),
            "policy_decision": "eligible_for_guarded_restart",
            "enforced_risk": self.policy["risk"],
        }

    def _restart_service(self, arguments: dict[str, Any]) -> dict[str, Any]:
        self._require_exact_keys(arguments, {"service", "reason"})
        service = arguments["service"]
        reason = arguments["reason"]
        if service != self.policy["allowed_service"]:
            raise ToolPolicyError("service_not_allowed", "Only netbox-worker may be restarted")
        if not isinstance(reason, str) or len(reason.strip()) < 10:
            raise ToolPolicyError("invalid_reason", "A concrete restart reason is required")
        if len(self.state.actions) >= self.policy["max_actions_per_run"]:
            raise ToolPolicyError("action_limit", "Only one remediation action is allowed per run")
        if self.state.phase != Phase.DIAGNOSED or self.state.diagnosis is None:
            raise ToolPolicyError("diagnosis_required", "record_diagnosis must succeed first")
        if self.state.persistent_blockers:
            raise ToolPolicyError(
                "persistent_failure", "Persistent failures require manual handling"
            )

        result = self.backend.restart_service(service)
        if not result.get("ok") or not result.get("executed"):
            error = self._error(
                str(result.get("error", "action_not_executed")),
                str(result.get("message", "The backend did not execute the action.")),
            )
            self.state.phase = Phase.BLOCKED
            self.state.blocked_reason = error["error"]["message"]
            error["phase"] = self.state.phase.value
            return error
        action = {
            **result,
            "reason": reason,
            "risk": self.policy["risk"],
        }
        self.state.actions.append(action)
        self.state.phase = Phase.REMEDIATED
        return {**action, "phase": self.state.phase.value, "verification_required": True}

    def report(self, model_summary: str) -> dict[str, Any]:
        return {
            "success": self.state.phase == Phase.VERIFIED,
            "phase": self.state.phase.value,
            "source": self.facts["source"],
            "diagnosis": self.state.diagnosis.as_dict() if self.state.diagnosis else None,
            "action": self.state.actions[-1] if self.state.actions else None,
            "verification": self.state.verification,
            "blocked_reason": self.state.blocked_reason,
            "model_summary": model_summary,
            "safety": {
                "allowed_service": self.policy["allowed_service"],
                "max_actions_per_run": self.policy["max_actions_per_run"],
                "persistent_blockers": self.state.persistent_blockers,
            },
        }
