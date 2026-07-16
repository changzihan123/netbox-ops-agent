from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
from importlib import resources
from pathlib import Path
from typing import Any


def load_stack_facts() -> dict[str, Any]:
    data_file = resources.files("netbox_ops_agent").joinpath("data/netbox-docker-stack.json")
    return json.loads(data_file.read_text(encoding="utf-8"))


def _read_git_head(source_dir: Path) -> tuple[str | None, str | None]:
    git_metadata = source_dir / ".git"
    if not git_metadata.exists():
        return None, None
    git = shutil.which("git")
    if not git:
        return None, "git executable is unavailable"
    completed = subprocess.run(
        [git, "rev-parse", "HEAD"],
        cwd=source_dir,
        check=False,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=10,
        shell=False,
    )
    if completed.returncode != 0:
        return None, "unable to read checkout HEAD"
    return completed.stdout.strip(), None


def inspect_source_checkout(source_dir: Path | None) -> dict[str, Any]:
    facts = load_stack_facts()
    source = facts["source"]
    if source_dir is None:
        return {
            "ok": True,
            "mode": "locked_analysis",
            "source": source,
            "services": facts["services"],
            "evidence": facts["source_evidence"],
            "notice": "Offline facts are pinned to the recorded upstream commit.",
        }

    compose_file = source_dir / "docker-compose.yml"
    if not compose_file.is_file():
        return {
            "ok": False,
            "mode": "live_checkout",
            "error": f"Missing {compose_file}",
            "source": source,
        }

    compose_text = compose_file.read_text(encoding="utf-8")
    evidence: list[dict[str, Any]] = []
    lines = compose_text.splitlines()
    for expected in facts["source_evidence"]:
        line_number = next(
            (index for index, line in enumerate(lines, start=1) if expected["needle"] in line),
            None,
        )
        evidence.append({**expected, "matched": line_number is not None, "line": line_number})

    version_file = source_dir / "VERSION"
    detected_version = (
        version_file.read_text(encoding="utf-8").strip() if version_file.is_file() else None
    )
    compose_sha256 = hashlib.sha256(compose_text.encode("utf-8")).hexdigest()
    git_head, git_error = _read_git_head(source_dir)
    version_matches = detected_version == source["version"]
    compose_matches = compose_sha256 == source["compose_sha256"]
    git_matches = git_head == source["commit"] if (source_dir / ".git").exists() else None
    mismatches: list[str] = []
    if not version_matches:
        mismatches.append("VERSION does not match the pinned release")
    if not compose_matches:
        mismatches.append("docker-compose.yml checksum does not match the pinned commit")
    if git_error:
        mismatches.append(git_error)
    elif git_matches is False:
        mismatches.append("Git HEAD does not match the pinned commit")
    if not all(item["matched"] for item in evidence):
        mismatches.append("Expected Compose evidence is missing")

    return {
        "ok": not mismatches,
        "mode": "live_checkout",
        "source": source,
        "checkout": {
            "path": str(source_dir.resolve()),
            "compose_sha256": compose_sha256,
            "compose_matches": compose_matches,
            "detected_version": detected_version,
            "version_matches": version_matches,
            "git_head": git_head,
            "git_matches": git_matches,
        },
        "services": facts["services"],
        "evidence": evidence,
        "mismatches": mismatches,
    }
