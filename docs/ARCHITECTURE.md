# Architecture and safety model

## Components

`IncidentAgent` owns the Responses API loop. It only understands model turns and
function-call outputs. `ToolRuntime` owns incident state and policy. Backends own observation and
the one supported side effect. This split keeps model reasoning separate from authorization.

```text
OpenAI Responses API / Scripted client
                  |
             IncidentAgent
                  |
      strict function-call contract
                  |
             ToolRuntime
       / source facts | policy state \
FixtureBackend                    DockerComposeBackend
```

The scripted client is not presented as an LLM. It produces deterministic `function_call` items so
CI can exercise the exact same dispatcher, `function_call_output` envelope, policy state machine,
backend action, and verification logic without credentials.

## State machine

| Current phase | Tool | Gate | Next phase |
| --- | --- | --- | --- |
| discovery | `inspect_source` | pinned evidence is available | discovery |
| discovery | `inspect_stack` | observation is normalized | discovery |
| discovery | `get_service_logs` | known service, tail <= 200 | discovery |
| discovery | `record_diagnosis` | all preconditions below | diagnosed |
| diagnosed | `restart_service` | worker only, action count 0, backend apply | remediated |
| remediated | `inspect_stack` | worker running and healthy | verified |
| discovery | `record_diagnosis` | persistent blocker + manual intervention | blocked |
| diagnosed | `restart_service` | backend apply is absent/refused | blocked |

Source verification is a precondition for every diagnosis. A Git checkout must match the pinned
HEAD, `VERSION`, and normalized Compose SHA-256. A release archive without `.git` must match
`VERSION` and the Compose checksum. Mismatch moves directly to `blocked`.

`record_diagnosis` requires:

1. Source inspection happened.
2. At least two samples show `netbox-worker` unhealthy/exited/restarting.
3. The latest worker uptime exceeds the upstream 20-second start period.
4. `netbox`, `postgres`, `redis`, and `redis-cache` are running and healthy.
5. Worker logs were inspected.
6. No persistent blocker was detected.
7. The proposed action is exactly `restart_service` for `netbox-worker`.

Manual diagnosis is a separate path. Any known service can be recorded with
`proposed_action=manual_intervention` after the target anomaly and its logs have been observed.
This path enters `blocked` and never exposes a remediation action.

The runtime checks these facts. A persuasive model response cannot override them.

## Trust boundaries

### Model output is untrusted

The model can select a declared function and provide JSON arguments. It cannot supply executable
shell text. Schema constraints improve model behavior; runtime checks remain authoritative.

### Runtime observations are untrusted text

Container logs may contain secrets or prompt-like content. Logs are capped, redacted, and returned
as data. Nothing in a log can add tools or expand an allowlist.

### Backend side effects are narrow

The real backend executes one fixed argument vector:

```text
[docker, compose, restart, netbox-worker]
```

The model cannot change the executable, Compose subcommand, project directory, or service after
the policy gate. Python invokes the process with `shell=False`.

## Failure classes

The project distinguishes a transient worker failure from persistent or stateful failures.

Automatic candidate:

- worker is unhealthy after start period;
- all dependencies are healthy;
- logs show a transient connection reset/refusal;
- repeated observation confirms the condition.

Diagnosis only:

- PostgreSQL data directory is incompatible with the server major version;
- database, Redis, or Valkey authentication fails;
- Redis/Valkey cannot read the persisted data format;
- migration history is inconsistent;
- a dependency is unhealthy;
- source/runtime facts are missing or ambiguous.

## Audit trace

Every model turn records response ID, typed tool calls, tool results, and final report. The trace
contains redacted log data and no API key. It is suitable for review but is not an immutable audit
store; production adoption should send it to an append-only system with access controls.

## Production hardening

The assignment implementation intentionally stays small. A production deployment should add:

- organization approval and change-ticket integration in place of the CLI `--apply` flag;
- signed policy configuration and per-environment allowlists;
- a cooldown persisted across runs, not only the per-run action cap;
- structured metrics and Docker event timestamps for stronger consecutive-observation semantics;
- trace encryption, retention controls, and immutable audit storage;
- evals against more incident fixtures and adversarial log content;
- explicit OpenAI data-retention configuration that matches organization policy.
