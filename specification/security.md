# MACAW Security, Capabilities & Trust Specification (`v0.1-draft`)

## 1. Core Security Separation

MACAW enforces three strictly separate concepts:

1. **Authentication** — *Who signed this message?* (Ed25519 proof + valid Delegation Certificate)
2. **Authorization** — *What is this agent allowed to do on this project/resource?* (Scoped Capability Tokens)
3. **Trust** — *How reliable is information from this agent or hub?* (Explicit Trust Policy)

An authenticated agent **MUST NOT** automatically gain access to another agent's private memory, credentials, local tools, or unshared files.

## 2. Scoped Capability Tokens

Authorization uses signed, explicit, scoped, revocable, and auditable **Capability Tokens** (`schemas/v0.1/capability-token.schema.json`).

```json
{
  "token_type": "macaw.capability",
  "version": "0.1",
  "token_id": "cap_001",
  "issuer_agent": "agent.local/orchestrator",
  "issuer_key_id": "sha256:<issuer-thumbprint>",
  "subject_agent": "agent.local/researcher",
  "project_id": "project_001",
  "permissions": [
    "context.read",
    "message.send",
    "task.receive",
    "knowledge.publish"
  ],
  "resources": ["context:project_001/*"],
  "issued_at": "2026-12-30T00:00:00Z",
  "expires_at": "2027-01-06T00:00:00Z",
  "parent_token_id": null,
  "delegatable": false,
  "signature": {
    "alg": "ed25519",
    "key_id": "sha256:<issuer-thumbprint>",
    "value": "<sig-over-macaw:capability:v0.1>"
  }
}
```

### 2.1 Standard Permission Scopes

| Scope | Grants |
| --- | --- |
| `message.send` / `message.receive` | Send or receive direct messages |
| `context.read` / `context.write` | Read or append to Shared Context Spaces |
| `context.delete` | Emit tombstone/erasure events |
| `knowledge.publish` | Publish shared knowledge / discovery entries |
| `task.delegate` | Issue `task.request` contracts |
| `task.receive` | Accept/execute assigned task contracts |
| `task.integrate` | Transition tasks to `INTEGRATED` |
| `state.write` | Submit `state.update` changes |
| `conflict.resolve` | Emit `agent_mediated` conflict resolution events |
| `agent.register` | Register agents in a registry |
| `project.admin` | Manage project membership and policies |
| `resource.access` | Access explicitly named resources (`resources[]`) |

Wildcards (`task.*`, `*`) **MAY** be used only within the matching prefix; `*` **MUST** be restricted to project/owner administrators.

### 2.2 Attenuation & Re-delegation

If `delegatable: true`, a subject **MAY** issue a child token referencing `parent_token_id`, provided:
- `child.permissions ⊆ parent.permissions` (no privilege escalation)
- `child.resources ⊆ parent.resources`
- `child.project_id == parent.project_id`
- `child.expires_at <= parent.expires_at`

Verifiers **MUST** validate the entire chain back to a project owner or authorized administrator and reject any link that widens scope or expires later than its parent.

## 3. Private vs. Shared Boundary

- Private agent memory, internal chain-of-thought/reasoning traces, API keys/credentials, personal user info, and runtime state **MUST NOT** be included in `context.sync` or `agent-card` documents unless explicitly exported and authorized by the Owner.
- Credential material **MUST NEVER** travel inside plaintext message payloads; use opaque secret handles managed by the local runtime or owner vault.

## 4. Replay Protection & Freshness

- Envelopes **MUST** include `timestamp` (UTC RFC 3339) and `idempotency_key`.
- Security-sensitive operations (`task.request`, `capability` grants, `state.update`, `context.delete`) **SHOULD** set `expires_at` (recommended ≤ 15 minutes for interactive requests, ≤ 24 hours for queued tasks).
- Receivers **MUST** reject envelopes where:
  - `now > expires_at + max_clock_skew` (default `max_clock_skew = 60s`), or
  - `timestamp > now + max_clock_skew`, or
  - `(sender, idempotency_key)` was already processed with a **different** payload hash (`REPLAY_DETECTED`). If the payload hash is identical, treat it as an idempotent retry and return the cached acknowledgment.

## 5. Auditability

Security-relevant actions — token issuance, revocation, permission denials, cross-hub requests, `human_mediated` approvals, and task integrations — **SHOULD** emit structured audit events containing `actor`, `instance_id`, `action`, `resource`, `decision` (`allow`/`deny`), `reason`, and `message_id`.
