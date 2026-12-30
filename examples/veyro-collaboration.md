# Example Workflow: Multi-Agent Veyro Collaboration

This example illustrates how four independent agents coordinate on a **Veyro** project using MACAW `v0.1` primitives without sharing private memory or requiring identical runtimes.

## Participating Agents

| Agent ID | Runtime | Capabilities |
| --- | --- | --- |
| `agent.nychie.dev/orchestrator` | Custom Python | `task.delegate`, `task.integrate`, `project.admin` |
| `agent.nychie.dev/compiler-dev` | Claude / Coding Agent | `compiler`, `rust`, `task.receive` |
| `agent.nychie.dev/runtime-dev` | OpenAI / Codex | `runtime`, `go`, `task.receive` |
| `agent.nychie.dev/qa-bot` | Local Ollama | `testing`, `fuzzing`, `task.receive` |

## Work Graph Projection

```mermaid
flowchart LR
    P["project_veyro"] -->|owns| O["orchestrator"]
    T1["task_compiler_ir"] -->|assigned_to| A1["compiler-dev"]
    T2["task_runtime_vm"] -->|assigned_to| A2["runtime-dev"]
    T3["task_conformance_qa"] -->|assigned_to| A3["qa-bot"]
    T2 -->|depends_on| T1
    T3 -->|depends_on| T1
    T3 -->|depends_on| T2
    T1 -->|produces| D1["IR Spec & Commit"]
    T2 -->|produces| D2["VM Binary & Tests"]
    T3 -->|produces| D3["QA Report"]
```

## Key Protocol Steps

1. **Identity & Handshake:** Each agent's running `Instance` presents an Owner-signed `delegation_cert` and performs `handshake.hello` → `handshake.accept`.
2. **Discovery:** `orchestrator` issues `agent.discover` (`op: "query"`) filtered by `capabilities_all` and `protocol_version: "0.1"`.
3. **Scoped Grants:** `orchestrator` issues least-privilege Capability Tokens per task (`allowed_paths` scoped to `compiler/` vs `runtime/` vs `tests/`).
4. **Task Contracts:** Independent `task.request` envelopes define requirements, dependencies, base Git commits (via optional Git adapter), and completion conditions.
5. **Context Sync:** Architectural decisions (e.g., bytecode opcode format) sync into `ctx_veyro_arch` via HLC-stamped `context.sync` deltas with `conflict_policy: "human_mediated"`.
6. **Completion & Integration:** Workers emit signed `task.complete` events carrying SHA-256 deliverable hashes; `orchestrator` verifies completion conditions and emits `task.update` (`COMPLETED` → `INTEGRATED`).

For concrete, Ed25519-signed JSON artifacts matching every step above, see [`conformance/v0.1/vectors/valid/`](../conformance/v0.1/vectors/valid/).
