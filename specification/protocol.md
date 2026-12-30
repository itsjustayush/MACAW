# MACAW Core Protocol Specification (`v0.1-draft`)

## 1. Status & Scope

This document defines the normative communication rules, transport negotiation, connection handshake, versioning, delivery guarantees, and error handling for **MACAW `v0.1`**.

The key words **MUST**, **MUST NOT**, **REQUIRED**, **SHALL**, **SHOULD**, **SHOULD NOT**, and **MAY** are to be interpreted as described in RFC 2119.

## 2. Protocol Versioning

- Protocol identifier: `"macaw"`
- Version format: `MAJOR.MINOR` (string, e.g., `"0.1"`).
- `MAJOR` increments indicate breaking wire or semantic changes; peers with mismatched `MAJOR` versions **MUST** reject the connection with `UNSUPPORTED_VERSION`.
- `MINOR` increments indicate backward-compatible additions (new optional fields, new message types). Receivers **MUST** ignore unknown optional fields when validating envelopes unless the `extensions` entry is marked critical.
- During `0.x` drafts, conformance is pinned to exact `0.1` vectors.

## 3. Transport Abstraction

MACAW decouples envelope semantics from underlying transports. A compliant `v0.1` node **MUST** preserve the full JSON envelope verbatim across transport hops.

| Transport ID | Mode | Primary Use | Recommended Binding |
| --- | --- | --- | --- |
| `http` | Request/response | Standard RPC, registry, snapshots | `POST /macaw/v0.1/messages` (`application/json`) |
| `websocket` | Full-duplex | Real-time collaboration | `GET /macaw/v0.1/ws` (JSON text frames) |
| `sse` | Server→client stream | Event & progress streaming | `GET /macaw/v0.1/events?cursor=...` (`text/event-stream`) |
| `queue` | Durable async | Offline delivery & retries | Broker adapter carrying full envelope JSON |
| `ipc` | Local duplex | Same-host multi-process agents | Unix domain socket with length-prefixed UTF-8 JSON |

### 3.1 Framing & Limits

- Default maximum envelope size: **1 MiB** (`1,048,576` bytes) serialized UTF-8. Larger payloads (artifacts, diffs, snapshots) **MUST** use content-addressed references (`content_ref` / `blob_ref`) rather than inline embedding.
- Implementations **MAY** negotiate a higher `max_frame_bytes` limit during handshake.

## 4. Connection Handshake & Transport Negotiation

Before sending application messages over a session-oriented transport (`websocket`, `ipc`, or authenticated `http` session), peers **MUST** complete a two-step signed handshake.

```mermaid
sequenceDiagram
    participant C as Initiator (Instance A)
    participant S as Responder (Instance B)
    C->>S: handshake.hello (versions, encodings, transports, nonce_a, delegation_cert_a)
    S->>C: handshake.accept (selected_version, selected_encoding, nonce_b, sig_over_a, delegation_cert_b)
    Note over C,S: Optional 3rd frame on duplex transports: C echoes sig_over_b to bind mutual proof
    C->>S: Signed application envelopes
```

### 4.1 `handshake.hello`

The initiator sends:
- `supported_versions`: non-empty list, e.g. `["0.1"]`
- `encodings`: non-empty list, `["json"]` in `v0.1`
- `transports`: list of supported transport IDs
- `capabilities`: negotiated protocol feature flags (e.g., `["sync.hlc", "tasks.contracts", "sig.ed25519"]`)
- `nonce`: 32-byte base64url random challenge unique to the session
- `instance_id` and `delegation_cert`: identity proof defined in [`identity.md`](identity.md)
- `max_frame_bytes`: optional integer (default `1048576`)

### 4.2 `handshake.accept` / `handshake.reject`

The responder selects the **highest mutually supported** `MAJOR.MINOR` version and encoding, echoes the initiator's `nonce` inside `peer_nonce`, signs `macaw:handshake-nonce:v0.1\n<peer_nonce>` with its Instance Ed25519 key inside `peer_nonce_signature`, includes its own fresh `nonce` and `delegation_cert`, and returns `handshake.accept`.

If no compatible version, encoding, or trust policy matches, the responder **MUST** return `handshake.reject` with a structured error code (`UNSUPPORTED_VERSION`, `UNSUPPORTED_ENCODING`, `AUTH_FAILED`, `POLICY_DENIED`).

On stateless `http` single-request endpoints, peers **MAY** authenticate each request independently via the envelope's Ed25519 `signature`, `timestamp`, `expires_at`, and `idempotency_key` (with attached delegation cert header `X-Macaw-Delegation` or inline `key_id` lookup).

## 5. Communication Modes & Delivery Guarantees

MACAW supports a hybrid communication model:

1. **Real-time mode:** Direct delivery over `websocket` or `ipc` for active collaboration.
2. **Asynchronous / persistent mode:** Stored delivery via runtime inbox or `queue` when the recipient is offline, with catch-up replay on reconnect.
3. **Streaming mode:** Incremental `task.update` or `event.publish` frames over `websocket` or `sse`.

### 5.1 Delivery Semantics

| Message Class | Guarantee | Deduplication |
| --- | --- | --- |
| `task.*`, `context.sync`, `state.update`, `request`, `response` | **At-least-once** (persistent) | Receiver **MUST** deduplicate by `(sender, idempotency_key)` for ≥ 24 hours |
| `message` | **At-least-once** by default (or `best_effort` if `delivery.qos = "best_effort"`) | Same as above when persistent |
| `event.publish` (telemetry/heartbeats) | `best_effort` or `at_least_once` per topic config | Optional for ephemeral topics |

### 5.2 Retry Policy & Dead Lettering

When delivery fails with a transient error (`TRANSPORT_UNAVAILABLE`, `RATE_LIMITED`, `INTERNAL_ERROR`):
- Senders **SHOULD** retry with exponential backoff + jitter: `base = 1s`, `factor = 2`, `max = 60s`, `max_attempts = 8`.
- Retries **MUST** preserve the original `message_id` and `idempotency_key` and **MUST NOT** re-generate timestamps past `expires_at`.
- Terminal errors (`SCHEMA_INVALID`, `SIGNATURE_INVALID`, `PERMISSION_DENIED`, `UNSUPPORTED_VERSION`, `INVALID_TRANSITION`) **MUST NOT** be retried automatically.
- Exhausted persistent messages **MUST** emit a local `delivery.failed` event containing the original `message_id` and last error.

## 6. Standard Error Codes

| Code | Retryable | Meaning |
| --- | --- | --- |
| `SCHEMA_INVALID` | No | Envelope or payload failed JSON Schema validation |
| `UNSUPPORTED_VERSION` | No | Protocol version not supported |
| `UNSUPPORTED_ENCODING` | No | Encoding not supported |
| `SIGNATURE_INVALID` | No | Missing, malformed, or failed Ed25519 signature |
| `IDENTITY_INVALID` | No | Invalid or revoked delegation certificate / key |
| `REPLAY_DETECTED` | No | Expired message or reused nonce/idempotency conflict |
| `PERMISSION_DENIED` | No | Sender lacks required scoped capability |
| `POLICY_DENIED` | No | Rejected by local or federation trust policy |
| `NOT_FOUND` | No | Unknown agent, project, context, or task ID |
| `INVALID_TRANSITION` | No | Illegal task contract lifecycle transition |
| `CONFLICT_DETECTED` | Conditional | Optimistic version or ownership conflict |
| `RATE_LIMITED` | Yes | Sender exceeded quota; honor `retry_after_ms` |
| `TRANSPORT_UNAVAILABLE` | Yes | Recipient offline or unreachable |
| `INTERNAL_ERROR` | Yes | Unexpected runtime error |

## 7. Boundary with External Protocols (MCP & Others)

MACAW is **agent↔agent** coordination. External protocols such as **MCP** (agent↔tool/resource) sit behind optional `adapters/`. Tool invocations **MUST NOT** bypass MACAW capability authorization when delegated across agents.
