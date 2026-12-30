# MACAW — Multi-Agent Communication Architecture

> **Connect agents, don't merge them.**
>
> Parent ecosystem: **Nychie Eco** · Status: **Milestone M1 (`v0.1.0-draft` specification)**

MACAW is an open, language-agnostic communication and collaboration architecture that enables independently developed AI agents (OpenAI/Codex, Anthropic/Claude, Google/Antigravity, Manus, Ollama, custom Python/Go/Rust/JS agents, and others) to discover one another, establish authenticated connections, exchange structured messages, share scoped context, synchronize knowledge, delegate work via task contracts, and collaborate across local, hub, and federated environments — without merging private memories or requiring identical runtimes.

## Repository Layout

| Path | Status | Purpose |
| --- | --- | --- |
| [`specification/`](specification/) | **M1 Active (`v0.1-draft`)** | Normative protocol specifications and ADR decision matrix |
| [`schemas/v0.1/`](schemas/v0.1/) | **M1 Active (`v0.1-draft`)** | JSON Schema (Draft 2020-12) definitions for envelopes, payloads, identity, capabilities, tasks, context, and Work Graph |
| [`conformance/v0.1/`](conformance/v0.1/) | **M1 Active** | Deterministic, Ed25519-signed conformance test vectors (valid & invalid) |
| [`tests/`](tests/) | **M1 Active** | Vector generator (`generate_vectors.py`) and zero-dependency verifier (`verify_conformance.py`) |
| [`examples/`](examples/) | **M1 Active** | End-to-end sample transcripts illustrating multi-agent workflows |
| [`docs/`](docs/) | **M1 Active** | Consolidated architecture overview and reference inspirations |
| [`core/`](core/) | Planned (M2) | Go reference runtime |
| [`sdk/`](sdk/) | Planned (M3) | Python-first SDK, followed by Go, TypeScript, and Rust |
| [`adapters/`](adapters/) | Planned (M6) | Optional adapters for MCP, Ollama, OpenAI, Git, and custom runtimes |
| [`studio/`](studio/) | Planned (Post-M5) | Optional control-plane UI and session inspector |

## Quick Start (M1 Conformance)

Verify all schemas, RFC 8785-style canonicalization rules, Ed25519 signatures, delegation chains, capability checks, task lifecycle transitions, and negative test cases:

```bash
python3 tests/verify_conformance.py
```

Regenerate the deterministic `v0.1` conformance vectors (requires `cryptography`):

```bash
python3 tests/generate_vectors.py
```

## Specification Index

1. [`specification/protocol.md`](specification/protocol.md) — Core lifecycle, handshake, transport negotiation, versioning, and delivery guarantees
2. [`specification/messages.md`](specification/messages.md) — Message envelope, canonicalization (JCS), message categories, and error format
3. [`specification/identity.md`](specification/identity.md) — Four-entity model (`Owner`, `Agent`, `Instance`, `Endpoint`), Ed25519 keys, delegation certs, and rotation
4. [`specification/security.md`](specification/security.md) — Scoped capability tokens, replay protection, authorization, and trust separation
5. [`specification/synchronization.md`](specification/synchronization.md) — Shared Context Spaces, HLC causal ordering, sync modes, and 3-tier conflict resolution
6. [`specification/tasks.md`](specification/tasks.md) — Event-sourced Task Contracts, lifecycle state machine, workspace ownership, and Work Graph
7. [`specification/federation.md`](specification/federation.md) — Agent Registry, discovery scopes, standalone/hub/federated topology, and cross-network trust
8. [`specification/adr/0001-open-decisions-matrix.md`](specification/adr/0001-open-decisions-matrix.md) — Explicit `v0.1-draft` resolutions for all 16 open decisions

## Roadmap

| Milestone | Scope | Status |
| --- | --- | --- |
| **M1** | Protocol specification, message schemas, identity, and conformance vectors | **Drafted (`v0.1-draft`)** |
| **M2** | Go core server, registration, and HTTP/WebSocket messaging | Planned |
| **M3** | Python and Go SDKs, agent discovery | Planned |
| **M4** | Shared Context Spaces, HLC event log, and synchronization | Planned |
| **M5** | Task contracts, capability enforcement, and conflict resolution | Planned |
| **M6** | Federation, distributed deployments, and MCP/Git/LLM adapters | Planned |

## Licensing

Project licensing and governance remain **Proposed** (see `DEC-15` in [`specification/adr/0001-open-decisions-matrix.md`](specification/adr/0001-open-decisions-matrix.md)). Apache-2.0 is recommended for protocol code/SDKs and CC-BY-4.0 (or Apache-2.0) for specification text, pending formal sign-off by Nychie Eco.
