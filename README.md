# netbox-ops-agent

一个面向 [`netbox-community/netbox-docker`](https://github.com/netbox-community/netbox-docker)
的受控运维 Agent。它使用 OpenAI Responses API 的原生 Function Calling 数据结构，完成：

> 发现异常 -> 收集证据 -> 给出诊断建议 -> 执行一个受控动作 -> 复验结果

本项目不是从模型文本中解析“命令”。模型返回 `function_call`，执行器回传
`function_call_output`；所有工具参数、状态转换和动作边界都由代码验证。

## 一分钟复现

离线演示不需要 Docker、API Key 或第三方 Python 包。它使用与真实模式相同的工具协议和
状态机，模拟 `netbox-worker: unhealthy -> restart -> healthy`：

```powershell
$env:PYTHONPATH = "src"
python -m netbox_ops_agent.cli demo `
  --trace examples/demo-trace.json `
  --report examples/demo-report.json
```

Linux/macOS：

```bash
PYTHONPATH=src python -m netbox_ops_agent.cli demo \
  --trace examples/demo-trace.json \
  --report examples/demo-report.json
```

成功时退出码为 `0`，最终报告的核心字段如下：

```json
{
  "success": true,
  "phase": "verified",
  "diagnosis": {
    "service": "netbox-worker",
    "recommendation": "Restart only netbox-worker, then verify its health."
  },
  "action": {
    "action": "restart_service",
    "service": "netbox-worker",
    "executed": true,
    "simulated": true
  },
  "verification": {
    "health": "healthy"
  }
}
```

`simulated: true` 明确表示动作只改变 Fixture 状态。真实 Docker 模式返回
`simulated: false`。

## 为什么是真正的 Tool Calling

工具定义采用 Responses API 的 function tool 结构：

```json
{
  "type": "function",
  "name": "restart_service",
  "description": "Restart exactly the allowlisted netbox-worker service...",
  "parameters": {
    "type": "object",
    "properties": {
      "service": {"type": "string", "enum": ["netbox-worker"]},
      "reason": {"type": "string"}
    },
    "required": ["service", "reason"],
    "additionalProperties": false
  },
  "strict": true
}
```

运行循环执行以下协议：

1. POST `/v1/responses`，提交 `tools`。
2. 读取响应 `output[]` 中的 `type=function_call`、`call_id`、`name`、`arguments`。
3. 在本地策略层执行工具。
4. 将结果以 `type=function_call_output` 和原 `call_id` 回传。
5. 使用 `previous_response_id` 继续，直到模型不再请求工具。

实现见 [`model.py`](src/netbox_ops_agent/model.py) 和
[`agent.py`](src/netbox_ops_agent/agent.py)。接口依据 OpenAI 官方
[Function calling guide](https://developers.openai.com/api/docs/guides/function-calling) 和
[Responses API reference](https://developers.openai.com/api/reference/responses/create)。

## 强制闭环

```mermaid
sequenceDiagram
    participant M as Model
    participant A as Agent loop
    participant P as Policy runtime
    participant B as Fixture / Docker backend

    M->>A: function_call inspect_source
    A->>P: verify pinned source facts
    M->>A: function_call inspect_stack
    P->>B: read Compose state
    M->>A: function_call get_service_logs
    P->>B: read bounded, redacted logs
    M->>A: function_call inspect_stack
    P->>B: confirm anomaly again
    M->>A: function_call record_diagnosis
    P->>P: validate evidence and safety gates
    M->>A: function_call restart_service
    P->>B: restart netbox-worker once
    M->>A: function_call inspect_stack
    P->>B: verify healthy
    A-->>M: verified incident report
```

`record_diagnosis` 是有状态工具，不是装饰性文本。它必须在动作前成功，且同时保存异常、
证据、建议、拟执行动作和风险说明。动作后的 `inspect_stack` 也不可省略；未达到
`verified` 时进程返回非零退出码。

Agent 在非终态向 API 发送 `tool_choice="required"`；只有达到 `verified` 或安全阻断的
`blocked` 状态才接受纯文本结束。持久故障会记录 `manual_intervention` 诊断并进入
`blocked`，不会调用处置工具。

## netbox-docker 数据基线

分析锁定到以下上游版本，避免把浮动分支当成固定事实：

| 字段 | 值 |
| --- | --- |
| Repository | `netbox-community/netbox-docker` |
| Branch | `release` |
| Commit | [`55edb986b22c...`](https://github.com/netbox-community/netbox-docker/commit/55edb986b22c12b69ec89c79c8ccc7fdea88c5b5) |
| NetBox Docker version | `5.0.1` |
| Compose SHA-256 | `89e6660e0f842ee39185540b96eed9f0659636fca9c123457603cc05272cadc5` |
| Compose source | [`docker-compose.yml`](https://github.com/netbox-community/netbox-docker/blob/55edb986b22c12b69ec89c79c8ccc7fdea88c5b5/docker-compose.yml) |

项目从上游 Compose 得到的关键事实包括：

- `netbox-worker` 运行 `manage.py rqworker`。
- worker 健康检查只验证 `rqworker` 进程存在，不能证明 Redis 队列可用。
- `netbox`、PostgreSQL、Redis/Valkey 和 Redis cache 都有独立健康信号。
- PostgreSQL 18 使用持久卷，数据库大版本不兼容不能靠自动重启修复。
- worker 的 `start_period` 为 20 秒，启动宽限期内的 unhealthy 不应触发动作。

结构化来源、证据串、策略和参考 issue 位于
[`netbox-docker-stack.json`](src/netbox_ops_agent/data/netbox-docker-stack.json)。

## 为什么只重启 netbox-worker

处置动作固定为：

```text
docker compose restart netbox-worker
```

执行器使用参数数组调用进程，不接受模型生成的 shell 文本。选择 worker 的原因是它没有
独立业务数据卷；同时必须承认重启可能中断正在执行的后台 job。

| 策略 | 强制方式 |
| --- | --- |
| 仅允许 `netbox-worker` | 工具 JSON Schema enum + 运行时二次校验 |
| 不碰数据库/缓存/卷 | 没有对应动作工具，非 allowlist 服务直接拒绝 |
| 避免启动假阳性 | worker uptime >= 20 秒，且至少两次异常观测 |
| 避免依赖故障误重启 | `netbox/postgres/redis/redis-cache` 必须全部 healthy |
| 持久故障不自动处置 | DB 版本、认证、迁移、RDB 格式信号会封锁动作 |
| stopped/missing 不漏报 | `docker compose ps --all` + 固定五服务清单补齐缺失项 |
| 防止动作循环 | 每次 incident 最多执行一次 restart |
| 人工授权真实动作 | Docker 模式必须显式传入 `--apply` |
| 避免秘密泄露 | 日志限制为 200 行并对 password/token/secret/Bearer 脱敏 |
| 确认恢复 | restart 后必须再次 `inspect_stack` 到 healthy |

真实后端在动作后的 `inspect_stack` 内最多轮询 30 秒，避免容器刚重启时的 `starting`
状态被立刻当成最终失败；轮询只读取状态，不会追加动作。

未带 `--apply` 时，Agent 仍可发现异常并记录建议，但后端会拒绝真实动作，最终退出码非零。
PostgreSQL、Redis/Valkey、NetBox 或缺失服务等问题可记录
`proposed_action=manual_intervention` 并进入 `blocked` 终态，但永远不会获得动作能力。

## 真实 Docker 模式

前置条件：

- Python 3.10+
- Docker Engine 与 Docker Compose v2
- 一个本地 `netbox-docker` checkout
- `OPENAI_API_KEY`

```powershell
git clone --branch release https://github.com/netbox-community/netbox-docker.git
git -C netbox-docker checkout 55edb986b22c12b69ec89c79c8ccc7fdea88c5b5
cd netbox-ops-agent
python -m pip install -e .
$env:OPENAI_API_KEY = "your-key"
$env:OPENAI_MODEL = "gpt-5-mini"

# 只诊断，动作会被后端拒绝
netbox-ops-agent run --project-dir ..\netbox-docker

# 授权最多一次 netbox-worker 重启，并强制复验
netbox-ops-agent run --project-dir ..\netbox-docker --apply
```

可通过 `OPENAI_BASE_URL` 或 `--base-url` 指定兼容端点。API Key 只进入 Authorization
header，不写入 trace。

真实模式会在任何动作前校验 `VERSION=5.0.1`、Compose SHA-256，以及 Git checkout
存在时的 HEAD commit。任一项不匹配都会直接进入 `blocked`；对于不带 `.git` 的发布归档，
使用 VERSION 与固定 Compose 校验和完成核验。

## 测试

项目只使用 Python 标准库，测试不需要联网：

```powershell
$env:PYTHONPATH = "src;."
python -m unittest discover -s tests -v
```

覆盖范围：

- 完整离线 function-call 闭环与固定工具顺序
- 诊断前动作拒绝
- 非 worker 服务拒绝
- 两次异常观测门禁
- 持久数据库故障封锁
- PostgreSQL 持久故障的人工处置诊断闭环
- stopped 与缺失服务检测
- 固定来源版本/校验和阻断
- `--apply` 授权门禁
- 单次动作上限
- 日志秘密脱敏
- Responses API 输出解析
- Docker Compose JSON 状态解析

CI 会运行测试和完整 demo，并上传 trace/report artifact。

## 项目结构

```text
src/netbox_ops_agent/
  agent.py       Responses Tool Calling 循环
  model.py       OpenAI HTTP 客户端与离线 scripted client
  tools.py       工具 schema、状态机和安全策略
  backends.py    Docker Compose / Fixture 后端
  source.py      上游来源核验
  data/          固定来源事实与离线异常场景
tests/           闭环与安全测试
docs/            架构和决策说明
examples/        可审阅的 demo trace/report
```

更多设计细节见 [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)。

## 明确边界

- Fixture demo 验证 Agent 协议和策略，不代表操作了真实容器。
- 真实环境是否应重启仍取决于组织变更流程；`--apply` 是最低授权门槛，不替代审批系统。
- 本项目刻意不提供 `down`、`rm`、volume、数据库、Redis 或 NetBox Web 服务动作。
- 官方 issue 中的 PostgreSQL 大版本不兼容、Valkey 数据格式不兼容、迁移与认证故障只给建议，
  不自动处置。

## License

Apache-2.0。上游名称、链接和事实仅用于分析与归属说明；项目不包含上游容器镜像。
