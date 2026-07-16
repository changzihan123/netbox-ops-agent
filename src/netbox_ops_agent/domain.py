from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Phase(str, Enum):
    DISCOVERY = "discovery"
    DIAGNOSED = "diagnosed"
    REMEDIATED = "remediated"
    VERIFIED = "verified"
    BLOCKED = "blocked"


@dataclass(frozen=True)
class FunctionCall:
    call_id: str
    name: str
    arguments: str


@dataclass(frozen=True)
class ModelTurn:
    response_id: str
    calls: list[FunctionCall] = field(default_factory=list)
    text: str = ""


@dataclass
class Diagnosis:
    service: str
    anomaly_summary: str
    evidence: list[str]
    recommendation: str
    proposed_action: str
    risk_acknowledgement: str

    def as_dict(self) -> dict[str, Any]:
        return {
            "service": self.service,
            "anomaly_summary": self.anomaly_summary,
            "evidence": self.evidence,
            "recommendation": self.recommendation,
            "proposed_action": self.proposed_action,
            "risk_acknowledgement": self.risk_acknowledgement,
        }


@dataclass
class IncidentState:
    phase: Phase = Phase.DISCOVERY
    source_inspected: bool = False
    status_samples: list[list[dict[str, Any]]] = field(default_factory=list)
    logs_inspected: set[str] = field(default_factory=set)
    persistent_blockers: list[str] = field(default_factory=list)
    blockers_by_service: dict[str, list[str]] = field(default_factory=dict)
    diagnosis: Diagnosis | None = None
    actions: list[dict[str, Any]] = field(default_factory=list)
    verification: dict[str, Any] | None = None
    blocked_reason: str | None = None

    def service_samples(self, service: str) -> list[dict[str, Any]]:
        matches: list[dict[str, Any]] = []
        for sample in self.status_samples:
            matches.extend(item for item in sample if item.get("service") == service)
        return matches

    def latest_services(self) -> dict[str, dict[str, Any]]:
        if not self.status_samples:
            return {}
        return {item["service"]: item for item in self.status_samples[-1]}
