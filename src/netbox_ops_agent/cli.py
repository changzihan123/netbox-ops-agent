from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any

from .agent import IncidentAgent
from .backends import DockerComposeBackend, FixtureBackend
from .model import OpenAIResponsesClient, ScriptedResponsesClient
from .tools import ToolRuntime


DEFAULT_PROMPT = (
    "Investigate the current netbox-docker stack. Detect an anomaly, record a diagnosis and "
    "recommendation, take only the permitted remediation action when safe, and verify the result."
)


def _write_json(path: str | None, payload: dict[str, Any]) -> None:
    if not path:
        return
    output = Path(path)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Guarded Tool Calling agent for netbox-docker")
    subparsers = parser.add_subparsers(dest="command", required=True)

    demo = subparsers.add_parser("demo", help="Run the offline unhealthy-worker closed loop")
    demo.add_argument("--trace", help="Write the complete function-call trace as JSON")
    demo.add_argument("--report", help="Write the final incident report as JSON")

    run = subparsers.add_parser("run", help="Use a real model and Docker Compose checkout")
    run.add_argument("--project-dir", required=True, help="Path to a netbox-docker checkout")
    run.add_argument("--model", default=os.environ.get("OPENAI_MODEL", "gpt-5-mini"))
    run.add_argument("--prompt", default=DEFAULT_PROMPT)
    run.add_argument("--apply", action="store_true", help="Authorize one guarded worker restart")
    run.add_argument("--trace", default="incident-trace.json")
    run.add_argument("--report", default="incident-report.json")
    run.add_argument(
        "--base-url", default=os.environ.get("OPENAI_BASE_URL", "https://api.openai.com/v1")
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.command == "demo":
            backend = FixtureBackend.worker_unhealthy(apply_actions=True)
            runtime = ToolRuntime(backend)
            agent = IncidentAgent(ScriptedResponsesClient(), runtime, model="scripted-demo")
            report, trace = agent.run(DEFAULT_PROMPT)
        else:
            backend = DockerComposeBackend(Path(args.project_dir), apply_actions=args.apply)
            runtime = ToolRuntime(backend)
            client = OpenAIResponsesClient(
                os.environ.get("OPENAI_API_KEY", ""), base_url=args.base_url
            )
            agent = IncidentAgent(client, runtime, model=args.model)
            report, trace = agent.run(args.prompt)

        _write_json(args.trace, trace)
        _write_json(args.report, report)
        print(json.dumps(report, indent=2, ensure_ascii=False))
        return 0 if report["success"] else 2
    except (RuntimeError, ValueError) as exc:
        error = json.dumps({"success": False, "error": str(exc)}, ensure_ascii=False)
        print(error, file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
