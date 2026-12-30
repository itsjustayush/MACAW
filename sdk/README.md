# MACAW SDKs (`sdk/`) — M3

Client SDKs implementing the `v0.1` specification and verified live against the Go `macawd` server and [`conformance/v0.1/`](../conformance/v0.1/):

1. [`python/`](python/) — **Active (`v0.1.0a1`)**: Ed25519 identity, handshake, Agent Card announce/discover, HTTP & pure-stdlib WebSocket messaging, inbox polling, and Task Contract helpers (`cryptography` is the only dependency).
2. [`go/`](go/) — **Active (`v0.1`)**: Zero-external-dependency Go client SDK wrapping `core/protocol`, `core/identity`, and `core/transport`.
3. `javascript/` — Planned (TypeScript/JS SDK)
4. `rust/` — Planned (Rust SDK)
