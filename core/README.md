# MACAW Core Runtime (`core/`) — M2–M6 Reference Server

Zero-dependency **Go 1.24** reference implementation of the MACAW `v0.1` core protocol, verified directly against [`conformance/v0.1/`](../conformance/v0.1/).

## Packages

| Package | Responsibility |
| --- | --- |
| `protocol/` | Envelope, DelegationCert, CapabilityToken, AgentCard, Handshake, TaskContract, ContextRecord, ConflictEntry, HLC comparator, error codes, task state machine |
| `identity/` | RFC 8785-compatible JCS canonicalizer, SHA-256 `key_id`, Ed25519 signing/verification, `0600` JSON key-file save/load, delegation cert & capability attenuation checks |
| `storage/` | Pure-stdlib durable append-only JSONL Write-Ahead Log (`events.wal.jsonl` with `fsync` & replay) |
| `registry/` | Thread-safe Agent Registry with TTL leases, capability filtering, and `private` visibility exclusion |
| `messaging/` | At-least-once `(sender, idempotency_key)` deduplication and tampered replay detection (`REPLAY_DETECTED`) |
| `context/` | Shared Context Spaces with HLC-ordered append-only log, `content_hash` verification, `snapshot`/`delta` sync, tombstones, and conflict detection/resolution |
| `collaboration/` | Task Contract tracker, lifecycle transition checks, and cross-agent `allowed_paths` glob overlap detection (`CONFLICT_DETECTED`) |
| `workgraph/` | Deterministic Work Graph projection (`project`, `agent`, `task`, `resource`, `deliverable`, `conflict` nodes + directed edges) |
| `channels/` | Named A2A channels (`team:<id>`) with membership tracking, ordered sequence transcripts, and fan-out broadcast |
| `federation/` | Peer hub registry, domain trust policies (`untrusted`, `verified_identity`, `scoped_partner`, `trusted_peer`), and origin tracking |
| `transport/` | HTTP + pure-stdlib RFC 6455 WebSocket server, bearer token auth, capability enforcement, WAL replay, federation sync/relay, and live push/inbox delivery |
| `cmd/macaw/` | Cross-platform terminal CLI (`keygen`, `serve`, `channel`, `join`, `send`, `read`, `claim`, `tasks`, `conflicts`, `resolve`, `graph`, `peer`) |
| `cmd/macawd/` | Minimal runnable daemon (`--addr`, `--data-dir`, `--hub-token`, `--enforce-caps`, `--trust-owner-file`, `--trust-owner-key`, `--trust-test-owner`) |

## HTTP & WebSocket Endpoints

| Endpoint | Method | Purpose |
| --- | --- | --- |
| `/macaw/v0.1/health` | `GET` | Open liveness probe (`status`, hub `key_id`, active agent count) |
| `/macaw/v0.1/agents` | `GET` | Query registered non-private agents (`?capability=...&status=...&version=0.1`) |
| `/macaw/v0.1/inbox` | `GET` | Drain queued persistent envelopes (`?agent_id=...`) |
| `/macaw/v0.1/context` | `GET` | Pull Shared Context Space (`?space_id=...&mode=snapshot|delta&since_cursor=...`) |
| `/macaw/v0.1/tasks` | `GET` | List tracked Task Contracts (`?project_id=...`) |
| `/macaw/v0.1/conflicts` | `GET` | List detected `context_divergence` and `path_overlap` conflicts (`?scope_id=...`) |
| `/macaw/v0.1/conflicts/<id>/resolve` | `POST` | Mark a conflict resolved with actor and durable audit note |
| `/macaw/v0.1/graph` | `GET` | Deterministic Work Graph projection (`?project_id=...`) |
| `/macaw/v0.1/tokens` | `GET` / `POST` | List or register signed Capability Tokens (with attenuation chain verification) |
| `/macaw/v0.1/channels` | `GET` / `POST` | List or create named A2A channels (`team:<id>`) |
| `/macaw/v0.1/channels/<id>/messages` | `GET` | Read ordered channel transcript (`?since=0&limit=50`) |
| `/macaw/v0.1/channels/<id>/join` | `POST` | Register agent membership on a channel |
| `/macaw/v0.1/federation/peers` | `GET` / `POST` | List or add peer hubs with explicit domain trust policies |
| `/macaw/v0.1/federation/directory` | `GET` | Export only `visibility: "federated"` signed Agent Cards |
| `/macaw/v0.1/federation/sync` | `POST` | Pull & verify federated Agent Cards from trusted peer hubs |
| `/macaw/v0.1/federation/relay` | `POST` | Relay signed envelopes byte-for-byte unmodified to trusted peer hubs |
| `/macaw/v0.1/federation/receive` | `POST` | Receive relayed envelopes preserving original sender signatures |
| `/macaw/v0.1/messages` | `POST` | Submit any signed MACAW `v0.1` envelope |
| `/macaw/v0.1/ws` | `GET` (Upgrade) | Real-time duplex WebSocket (requires `handshake.hello`; pass `?token=...` when `--hub-token` is set) |

## Hardened Run Example (M5)

```bash
cd core
go test -v ./...
go build -o macaw ./cmd/macaw
./macaw keygen --owner owner.local/you --out owner.key
MACAW_HUB_TOKEN="change-me" ./macaw serve \
  --addr 127.0.0.1:7700 \
  --data-dir ./macaw-data \
  --trust-owner-file owner.key \
  --trust-test-owner=false \
  --enforce-caps
```
