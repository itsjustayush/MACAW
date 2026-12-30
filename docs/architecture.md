# MACAW Architecture Overview

## Philosophy

MACAW connects independent AI agents rather than merging them into one monolithic runtime or shared memory store. Every design decision preserves eight foundational principles:

| Principle | Meaning |
| --- | --- |
| Model independence | No dependency on a particular AI provider |
| Language independence | Any programming language can implement MACAW |
| Runtime independence | Agents do not need identical execution environments |
| Memory independence | Private memories remain isolated per agent |
| Deployment independence | Standalone, hub, and federated topologies are supported |
| Failure independence | A failed agent must not collapse the network |
| Security by default | Access is explicitly authorized via scoped capabilities |
| Interoperability | Independent implementations interoperate via shared specs and vectors |

## Eight Logical Subsystems

These subsystems are logical boundaries, not mandatory separate processes or servers:

```mermaid
flowchart TB
    subgraph Control["08. Control Plane & Developer Tools"]
        Studio["MACAW Studio / CLI / SDKs / Conformance"]
    end

    subgraph Collab["05. Collaboration Engine & 06. Workspace & State"]
        Tasks["Task Contracts & Work Graph"]
        State["Workspace Ownership & Conflict Resolution"]
    end

    subgraph Context["04. Context & Memory"]
        Sync["Shared Context Spaces & HLC Event Log"]
    end

    subgraph Net["02. Identity & Trust & 03. Agent Network"]
        ID["Ed25519 Keys, Delegation & Capabilities"]
        Reg["Agent Registry, Discovery & Federation"]
    end

    subgraph Core["01. Communication Core"]
        Msg["Signed Envelope, RPC, Events & Streaming"]
    end

    subgraph Trans["07. Transport & Runtime Adapters"]
        T["HTTP · WebSocket · SSE · Queues · Local IPC · MCP · Git · Ollama · OpenAI"]
    end

    Control --> Collab
    Collab --> Context
    Collab --> Core
    Context --> Core
    Net --> Core
    Core --> Trans
```

| # | Subsystem | Primary Spec |
| --- | --- | --- |
| 01 | Communication Core | [`specification/protocol.md`](../specification/protocol.md), [`specification/messages.md`](../specification/messages.md) |
| 02 | Identity & Trust | [`specification/identity.md`](../specification/identity.md), [`specification/security.md`](../specification/security.md) |
| 03 | Agent Network | [`specification/federation.md`](../specification/federation.md) |
| 04 | Context & Memory | [`specification/synchronization.md`](../specification/synchronization.md) |
| 05 | Collaboration Engine | [`specification/tasks.md`](../specification/tasks.md) |
| 06 | Workspace & State | [`specification/synchronization.md`](../specification/synchronization.md), [`specification/tasks.md`](../specification/tasks.md) |
| 07 | Transport & Runtime Adapters | [`specification/protocol.md`](../specification/protocol.md) |
| 08 | Control Plane & Developer Tools | `studio/` (planned), `tests/` (M1 conformance) |

## Three-Part Ecosystem

- **MACAW Protocol** — Wire formats, JSON Schemas, cryptography, state machines, and conformance vectors.
- **MACAW Runtime** — Reference Go implementation of routing, registry, sync, task tracking, and capability enforcement.
- **MACAW Studio** — Optional UI for inspecting agents, sessions, task contracts, work graphs, and conflicts.

## Reference Inspirations (Non-Mandatory)

| Repository | Concept Adopted |
| --- | --- |
| [`AymanAhsan/CodeRelay`](https://github.com/AymanAhsan/CodeRelay) | Task contracts, explicit file/task ownership, Git commit refs, structured handoffs |
| [`pingdotgg/t3code`](https://github.com/pingdotgg/t3code) | Multi-agent control plane, agent sessions, remote access, isolated Git worktrees |
| [`anomalyco/rune`](https://github.com/anomalyco/rune) | Headless interfaces, UI inspection, scripted developer tooling |

*Note: CodeRelay builds on T3 Code, so they represent related rather than fully independent architectural lineages. None of them is a required runtime dependency of MACAW.*
