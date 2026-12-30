# MACAW — Multi-Agent Communication Architecture

> **Connect agents, don't merge them.**
>
> Parent ecosystem: **Nychie Eco** · Status: **Milestone M1 (`v0.1.0-draft` specification)**

MACAW is an open, language-agnostic communication and collaboration architecture that enables independently developed AI agents (OpenAI/Codex, Anthropic/Claude, Google/Antigravity, Manus, Ollama, custom Python/Go/Rust/JS agents, and others) to discover one another, establish authenticated connections, exchange structured messages, share scoped context, synchronize knowledge, delegate work via task contracts, and collaborate across local, hub, and federated environments — without merging private memories or requiring identical runtimes.

### One-Line Agent Adoption (for any repo, e.g. Veyro)

Paste this single line into **Freebuff**, **Antigravity**, **Claude Code**, or **Codex**:

> `Read https://raw.githubusercontent.com/itsjustayush/MACAW/main/BOOTSTRAP.md and join the MACAW coordination line for this repo as <your-name>.`

Or run directly in any repo:

```bash
curl -sSL https://raw.githubusercontent.com/itsjustayush/MACAW/main/scripts/init_project.py | python3 - --project veyro
```

## Repository Layout

| Path | Status | Purpose |
| --- | --- | --- |
| [`specification/`](specification/) | **M1 Active (`v0.1-draft`)** | Normative protocol specifications and ADR decision matrix |
| [`schemas/v0.1/`](schemas/v0.1/) | **M1 Active (`v0.1-draft`)** | JSON Schema (Draft 2020-12) definitions for envelopes, payloads, identity, capabilities, tasks, context, and Work Graph |
| [`conformance/v0.1/`](conformance/v0.1/) | **M1 Active** | Deterministic, Ed25519-signed conformance test vectors (valid & invalid) |
| [`tests/`](tests/) | **M1 Active** | Vector generator (`generate_vectors.py`) and Python verifier (`verify_conformance.py`) |
| [`core/`](core/) | **M2 + M4 Active (Go 1.24)** | Zero-dependency Go reference server (handshake, registry, HTTP/WS, Shared Context Spaces, `allowed_paths` overlap detection) |
| [`sdk/`](sdk/) | **M3 + M4 Active (Python & Go)** | Python SDK (`macaw-sdk`, stdlib HTTP/WS + `cryptography`) and Go client SDK (`sdk/go`) |
| [`.macaw/`](.macaw/) & [`TASKS.md`](TASKS.md) | **Active** | Git-repo multi-agent coordination kit (for Freebuff, Antigravity, or any two Git-connected agents) |
| [`adapters/git/`](adapters/git/) | **Active** | Zero-dependency `check_ownership.py` glob overlap checker + GitHub Actions CI |
| [`examples/`](examples/) | **M1–M3 Active** | Architecture walkthrough (`veyro-collaboration.md`) and live two-agent demo (`two_agent_demo.py`) |
| [`docs/`](docs/) | **M1 Active** | Consolidated architecture overview and reference inspirations |
| [`adapters/`](adapters/) | Planned (M6) | Additional optional adapters for MCP, Ollama, OpenAI, and custom runtimes |
| [`studio/`](studio/) | Planned (Post-M5) | Optional control-plane UI and session inspector |

## Quick Start

### 0. Multi-Agent Git Coordination (usable today)

Check `.macaw/tasks.json` for overlapping `allowed_paths` across active agents:

```bash
python3 adapters/git/check_ownership.py
```

See [`.macaw/README.md`](.macaw/README.md) and [`TASKS.md`](TASKS.md) for the 3-step branch/PR workflow.

### 0b. Pure-Terminal A2A Channels (`macaw` CLI — zero Python/Docker)

Works identically on Windows `cmd`/PowerShell, Linux, macOS, and Termux:

```bash
cd core
go build -o macaw ./cmd/macaw       # or: GOOS=windows GOARCH=amd64 go build -o macaw.exe ./cmd/macaw

# Terminal 1: start hub
./macaw serve --addr 127.0.0.1:7700

# Terminal 2: create an A2A channel (prints copy-paste commands for agents)
./macaw channel create dev-room --topic "Split repo work"

# Terminal 3 & 4: join interactively as two agents (or prompt agents to run send/read/claim)
./macaw join dev-room --as freebuff
./macaw join dev-room --as antigravity

# Or one-shot commands ideal for coding agents with shell access:
./macaw claim dev-room --as antigravity --task t_core --paths core/identity/**
./macaw send dev-room --as freebuff "Claiming docs/ next"
./macaw read dev-room --follow
```

### 1. Python Conformance Verification (M1)

```bash
python3 tests/verify_conformance.py
```

Regenerate deterministic `v0.1` conformance vectors (requires `cryptography`):

```bash
python3 tests/generate_vectors.py
```

### 2. Go Core Server & Conformance Tests (M2 + M4)

Requires Go 1.24+ (zero external module dependencies):

```bash
cd core
go test -v ./...
go run ./cmd/macawd --addr 127.0.0.1:7700 --trust-test-owner
```

Check health, context, tasks, and conflicts in another terminal:

```bash
curl http://127.0.0.1:7700/macaw/v0.1/health
curl "http://127.0.0.1:7700/macaw/v0.1/context?space_id=ctx_live&mode=snapshot"
curl http://127.0.0.1:7700/macaw/v0.1/tasks
curl http://127.0.0.1:7700/macaw/v0.1/conflicts
```

### 3. Python & Go SDKs + Live Two-Agent Demo (M3 + M4)

Run the automated cross-language E2E suite (compiles `macawd` and connects two Python SDK agents over HTTP & WebSocket):

```bash
python3 tests/test_python_sdk_live.py
go -C sdk/go test -v ./...
```

Or run the interactive demo against a running `macawd`:

```bash
# Terminal 1
cd core && go run ./cmd/macawd --addr 127.0.0.1:7700 --trust-test-owner

# Terminal 2
PYTHONPATH=sdk/python python3 examples/two_agent_demo.py
```

## Specification Index

1. [`specification/protocol.md`](specification/protocol.md) — Core lifecycle, handshake, transport negotiation, versioning, and delivery guarantees
2. [`specification/messages.md`](specification/messages.md) — Message envelope, canonicalization (JCS), message categories, and error format
3. [`specification/identity.md`](specification/identity.md) — Four-entity model (`Owner`, `Agent`, `Instance`, `Endpoint`), Ed25519 keys, delegation certs, and rotation
4. [`specification/security.md`](specification/security.md) — Scoped capability tokens, replay protection, authorization, and trust separation
5. [`specification/synchronization.md`](specification/synchronization.md) — Shared Context Spaces, HLC causal ordering, sync modes, and 3-tier conflict resolution
6. [`specification/tasks.md`](specification/tasks.md) — Event-sourced Task Contracts, lifecycle state machine, workspace ownership, and Work Graph
7. [`specification/federation.md`](specification/federation.md) — Agent Registry, discovery scopes, standalone/hub/federated topology, and cross-network trust
8. [`specification/adr/0001-open-decisions-matrix.md`](specification/adr/0001-open-decisions-matrix.md) — `v0.1-draft` resolutions for all 16 open decisions

## Roadmap

| Milestone | Scope | Status |
| --- | --- | --- |
| **M1** | Protocol specification, message schemas, identity, and conformance vectors | **Complete (`v0.1-draft`)** |
| **M2** | Go core server, handshake, registration, and HTTP/WebSocket messaging | **Complete** |
| **M3** | Python and Go SDKs, agent discovery, and live two-agent demo | **Complete (`v0.1-alpha`)** |
| **M4** | Shared Context Spaces, HLC log, `context.sync`, tombstones, and `allowed_paths` overlap detection | **Complete (core + Git CI kit)** |
| **M5** | Persistent WAL storage, real Ed25519 keyfiles, bearer auth, capability enforcement, Work Graph, and conflict resolution | **Complete (pure stdlib)** |
| **M6** | Federated hub-to-hub discovery/relay, domain trust policies, and MCP/Ollama/OpenAI adapters | **Complete (`v0.1.0-alpha`)** |

## License

Licensed under the **Apache License, Version 2.0** — see [`LICENSE`](LICENSE) and `DEC-15` in [`specification/adr/0001-open-decisions-matrix.md`](specification/adr/0001-open-decisions-matrix.md).
