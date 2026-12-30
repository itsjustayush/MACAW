# MACAW Core Runtime (`core/`) — M2 Reference Server

Zero-dependency **Go 1.24** reference implementation of the MACAW `v0.1` core protocol, verified directly against [`conformance/v0.1/`](../conformance/v0.1/).

## Packages

| Package | Responsibility |
| --- | --- |
| `protocol/` | Envelope, DelegationCert, CapabilityToken, AgentCard, Handshake, HLC comparator, error codes, task state machine |
| `identity/` | RFC 8785-compatible JCS canonicalizer (UTF-16 key order, no HTML escaping), SHA-256 `key_id`, Ed25519 signing/verification, delegation cert & capability attenuation checks |
| `registry/` | Thread-safe Agent Registry with TTL leases, capability filtering, and `private` visibility exclusion |
| `messaging/` | At-least-once `(sender, idempotency_key)` deduplication and tampered replay detection (`REPLAY_DETECTED`) |
| `transport/` | HTTP + pure-stdlib RFC 6455 WebSocket server, signed 2-step handshake, routing, and persistent inbox replay on reconnect |
| `cmd/macawd/` | Minimal runnable daemon (`--addr`, `--trust-test-owner`) |

## HTTP & WebSocket Endpoints

| Endpoint | Method | Purpose |
| --- | --- | --- |
| `/macaw/v0.1/health` | `GET` | Runtime status, hub `key_id`, active agent count |
| `/macaw/v0.1/agents` | `GET` | Query registered non-private agents (`?capability=...&status=...&version=0.1`) |
| `/macaw/v0.1/inbox` | `GET` | Drain queued persistent envelopes (`?agent_id=...`) |
| `/macaw/v0.1/messages` | `POST` | Submit any signed MACAW `v0.1` envelope (handshake, discover, message, task.*) |
| `/macaw/v0.1/ws` | `GET` (Upgrade) | Real-time duplex WebSocket (requires `handshake.hello` first) |

## Run & Test

```bash
cd core
go test -v ./...
go run ./cmd/macawd --addr 127.0.0.1:7700 --trust-test-owner
```
