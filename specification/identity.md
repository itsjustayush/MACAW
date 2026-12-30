# MACAW Identity & Delegation Specification (`v0.1-draft`)

## 1. Four-Entity Identity Model

MACAW explicitly distinguishes four entities so logical identity survives restarts, multi-instance scaling, and key rotation:

| Entity | Identifier Format | Role | Cryptographic Key |
| --- | --- | --- | --- |
| **Owner** | `owner.<authority>/<slug>` | Person or organization controlling one or more agents | Long-lived root **Ed25519** keypair (kept offline/protected) |
| **Agent** | `agent.<authority>/<name>` | Logical AI agent identity (capabilities, reputation, ownership) | Bound to an Owner via signed declaration / agent card |
| **Instance** | `inst_<id>` | Concrete running deployment of an Agent | Short-lived/rotatable operational **Ed25519** keypair |
| **Endpoint** | URI (`https://...`, `wss://...`, `unix://...`, `ipc://...`) | Network location reaching an Instance | Transport TLS/noise optional; identity proved at envelope layer |

`<authority>` is either `local` (single-machine standalone), a DNS domain controlled by the owner (e.g., `nychie.dev`), or a self-certifying thumbprint (`k_<first-16-hex-of-owner-key-sha256>`).

## 2. Key Identifiers (`key_id`)

- Algorithm for `v0.1`: **Ed25519** (RFC 8032).
- Public key encoding in documents: **unpadded base64url** of raw 32-byte Ed25519 public key (`public_key`).
- Key identifier:
  ```text
  key_id = "sha256:" + lowercase_hex(SHA256(raw_32_byte_public_key))
  ```
- Optional interoperability alias: `did:key` (`z6Mk...` multicodec `0xed01` + 32-byte pubkey) MAY be carried as metadata on `agent-card` documents.

## 3. Instance Delegation Certificate

An Instance proves it acts on behalf of an Agent/Owner using a signed **Delegation Certificate** (`schemas/v0.1/delegation-cert.schema.json`):

```json
{
  "cert_type": "macaw.delegation",
  "version": "0.1",
  "cert_id": "cert_001",
  "owner_id": "owner.local/alice",
  "owner_key_id": "sha256:<owner-thumbprint>",
  "agent_id": "agent.local/developer",
  "instance_id": "inst_01JDEV001",
  "instance_public_key": "<base64url-32-bytes>",
  "instance_key_id": "sha256:<instance-thumbprint>",
  "issued_at": "2026-12-30T00:00:00Z",
  "expires_at": "2027-01-30T00:00:00Z",
  "allowed_scopes": ["message.send", "context.read", "context.write", "task.*"],
  "supersedes_key_id": null,
  "signature": {
    "alg": "ed25519",
    "key_id": "sha256:<owner-thumbprint>",
    "value": "<owner-sig-over-macaw:delegation:v0.1>"
  }
}
```

### 3.1 Verification Algorithm

To verify an incoming signed envelope from `sender` / `sender_instance`:
1. Locate the `delegation_cert` matching `sender_instance` and `envelope.signature.key_id`.
2. Confirm `cert.agent_id == envelope.sender` and `cert.instance_id == envelope.sender_instance`.
3. Confirm `cert.instance_key_id == sha256(base64url_decode(cert.instance_public_key))`.
4. Verify `cert.issued_at <= now < cert.expires_at` (allowing ≤ 60s clock skew).
5. Check revocation lists: neither `cert.cert_id` nor `cert.instance_key_id` is revoked.
6. Verify `cert.signature` using the trusted `owner_public_key` for `cert.owner_key_id`, over `macaw:delegation:v0.1\n<JCS(cert without signature)>`.
7. Verify `envelope.signature` using `cert.instance_public_key`, over `macaw:envelope:v0.1\n<JCS(envelope without signature)>`.
8. Verify any requested action is within `cert.allowed_scopes` **and** applicable capability tokens (see [`security.md`](security.md)).

## 4. Key Rotation & Revocation

### 4.1 Routine Rotation
1. Generate a new Instance Ed25519 keypair.
2. Issue a new Delegation Certificate with `supersedes_key_id` set to the outgoing `instance_key_id`.
3. During an optional grace window (default 24h), receivers accept both keys; afterward only the new key is accepted.
4. For Owner root key rotation, the previous Owner key signs a rotation notice referencing the new Owner `key_id` (and out-of-band pin updates in federated registries).

### 4.2 Revocation
An Owner revokes a compromised Instance immediately by publishing a signed `identity.revoked` event (referencing `cert_id` / `instance_key_id` and `reason`). Receiving hubs and agents **MUST** treat `REVOKED` as terminal for that key.

## 5. Instance Lifecycle States

```mermaid
stateDiagram-v2
    [*] --> STARTING
    STARTING --> ONLINE: handshake / register
    ONLINE --> IDLE: no active tasks
    IDLE --> ONLINE: task accepted
    ONLINE --> DEGRADED: health warning / missed partial sync
    DEGRADED --> ONLINE: recovered
    ONLINE --> DRAINING: graceful shutdown
    IDLE --> DRAINING: graceful shutdown
    DRAINING --> OFFLINE: finished / disconnected
    ONLINE --> STALE: heartbeat TTL expired
    STALE --> ONLINE: heartbeat resumed
    STALE --> OFFLINE: operator close
    STARTING --> REVOKED: owner revocation
    ONLINE --> REVOKED: owner revocation
    IDLE --> REVOKED: owner revocation
    STALE --> REVOKED: owner revocation
    REVOKED --> [*]
```

- Default registry heartbeat TTL: `60` seconds (`ttl_seconds`).
- Historical messages, task attributions, and event logs referencing a `STALE`, `OFFLINE`, or `REVOKED` Instance **MUST** remain intact for auditability.
