# MACAW Message Format & Envelope Specification (`v0.1-draft`)

## 1. Design Goals

Every MACAW communication uses a single standardized JSON **Envelope** separating routing, identity, causality, delivery metadata, and cryptographic signatures from the application-level `payload`.

Formal schemas: [`schemas/v0.1/envelope.schema.json`](../schemas/v0.1/envelope.schema.json) and [`schemas/v0.1/payloads/`](../schemas/v0.1/payloads/).

## 2. Envelope Structure

```json
{
  "protocol": "macaw",
  "version": "0.1",
  "message_id": "msg_01JXYZ0001ABCDE",
  "idempotency_key": "idem_01JXYZ0001ABCDE",
  "type": "task.request",
  "sender": "agent.local/developer",
  "sender_instance": "inst_01JDEV001",
  "recipient": "agent.local/researcher",
  "conversation_id": "conv_001",
  "correlation_id": "corr_001",
  "project_id": "project_001",
  "timestamp": "2026-12-30T12:00:00Z",
  "expires_at": "2026-12-31T12:00:00Z",
  "reply_to": null,
  "hlc": {
    "wall_ms": 1798632000000,
    "logical": 0,
    "node_id": "inst_01JDEV001"
  },
  "payload": {
    "contract_id": "task_001",
    "objective": "Research embedded database options",
    "context_ref": "ctx_001"
  },
  "capability_token_ref": "cap_001",
  "signature": {
    "alg": "ed25519",
    "key_id": "sha256:<64-lower-hex>",
    "value": "<base64url-unpadded-64-byte-signature>"
  }
}
```

### 2.1 Field Reference

| Field | Required | Type | Description |
| --- | --- | --- | --- |
| `protocol` | Yes | `"macaw"` | Fixed protocol marker |
| `version` | Yes | string | `MAJOR.MINOR` (`"0.1"`) |
| `message_id` | Yes | string | Globally unique message identifier (ULID/UUIDv7 recommended) |
| `idempotency_key` | Yes | string | Sender-scoped deduplication key (may equal `message_id`) |
| `type` | Yes | enum/string | Standard message type (Section 3) or namespaced extension (`x.<vendor>.<name>`) |
| `sender` | Yes | string | Logical `Agent` ID of sender |
| `sender_instance` | Yes | string | Running `Instance` ID holding the signing key |
| `recipient` | Yes | string | Target logical `Agent` ID, group URI (`team:<id>`), or broadcast topic (`topic:<name>`) |
| `conversation_id` | Yes | string | Thread/conversation scope |
| `correlation_id` | No | string | Groups causally linked request/response/subtask chains |
| `project_id` | No | string \| null | Associated project identifier |
| `timestamp` | Yes | RFC 3339 UTC | Sender wall-clock creation time (`Z` suffix required) |
| `expires_at` | No | RFC 3339 UTC | Expiration time after which receivers **MUST** reject as expired |
| `reply_to` | No | string \| null | `message_id` being replied to |
| `hlc` | No | object | Hybrid Logical Clock stamp (required on `context.sync`, `state.update`, and ordered `task.*` events) |
| `payload` | Yes | object | Type-specific body validated against matching payload schema |
| `capability_token_ref` | No | string \| null | Reference (or inline token ID) authorizing privileged operations |
| `extensions` | No | object | Optional namespaced extension metadata; unknown keys ignored |
| `signature` | Required on signed traffic | object | Detached Ed25519 signature over canonicalized envelope bytes excluding `signature` |

> **Compatibility note:** The informal `agent.developer` format from early drafts is allowed in display contexts; canonical `v0.1` IDs follow `agent.<authority>/<name>` (or `macaw:agent:<authority>:<name>`) — see [`identity.md`](identity.md).

## 3. Standard Message Categories

| Type | Category | Purpose | Payload Schema |
| --- | --- | --- | --- |
| `handshake.hello` | Session | Initiate version, encoding, and identity negotiation | `handshake.schema.json` |
| `handshake.accept` | Session | Accept session negotiation with signed challenge | `handshake.schema.json` |
| `handshake.reject` | Session | Reject negotiation with error code | `handshake.schema.json` |
| `message` | Core | Ordinary structured/text agent communication | `message.schema.json` |
| `request` | Core | Request information or an action | `request.schema.json` |
| `response` | Core | Respond to a `request` (`reply_to` required) | `response.schema.json` |
| `error` | Core | Report a protocol or processing failure (`reply_to` optional) | `error.schema.json` |
| `task.request` | Collab | Propose a structured Task Contract | `task.request.schema.json` |
| `task.update` | Collab | Report state transition, progress, or blocker | `task.update.schema.json` |
| `task.complete` | Collab | Report completion with deliverable references | `task.complete.schema.json` |
| `context.sync` | Sync | Exchange snapshot, delta, or tombstone context records | `context.sync.schema.json` |
| `state.update` | State | Publish versioned workspace/project state change | `state.update.schema.json` |
| `event.publish` | Events | Publish a domain or lifecycle event to subscribers | `event.publish.schema.json` |
| `agent.discover` | Network | Query or announce agent registry entries | `agent.discover.schema.json` |

### 3.1 Custom Extension Types

Implementations **MAY** define custom types prefixed with `x.<reverse-domain>.<event>`, e.g., `x.nychie.telemetry`. Receivers without a matching handler **SHOULD** ignore unknown extension events or return `SCHEMA_INVALID` if sent as a direct `request`.

## 4. Canonicalization & Signing Input (`RFC 8785 JCS`)

To guarantee identical signature bytes across Go, Python, Rust, and JavaScript:

1. Construct a copy of the envelope **without** the `signature` field (all other present fields included; **do not** add default `null` fields not present in the original message).
2. Serialize using **JSON Canonicalization Scheme (RFC 8785 / JCS)**:
   - UTF-8 encoded, no BOM, no extraneous whitespace (`","` and `":"` separators).
   - Object keys sorted lexicographically by Unicode code unit (UTF-16 order per RFC 8785; ASCII keys are identical across UTF-8/UTF-16).
   - Numbers formatted per ECMAScript `Number.prototype.toString()` rules; integers without trailing `.0`.
   - `null`, `true`, `false` serialized verbatim.
3. Prepend the domain separation tag:
   ```text
   macaw:envelope:v0.1\n<canonical-json-utf8-bytes>
   ```
4. Sign with Ed25519 and encode the 64-byte signature as **unpadded base64url** (RFC 4648 §5).

Domain separation prevents cross-context signature reuse between envelopes, delegation certs (`macaw:delegation:v0.1\n`), capability tokens (`macaw:capability:v0.1\n`), and agent cards (`macaw:agent-card:v0.1\n`).

### 4.1 Content Hashing

Whenever MACAW references immutable content (`content_hash`, `prev_hash`, `payload_hash`), it uses:
```text
sha256:<64-lowercase-hex-characters>
```
computed over the RFC 8785 canonical JSON bytes (for structured objects) or raw octet stream (for binary blobs).

## 5. Future Binary Encoding Path

JSON + JSON Schema is mandatory for `v0.1` interoperability. A future `v1.x` minor/major version may add Protocol Buffers (`encoding: "protobuf"`) negotiated via handshake while preserving identical envelope fields and semantic hashes.
