# MACAW Discovery, Registry & Federation Specification (`v0.1-draft`)

## 1. Deployment Topologies

MACAW supports three hybrid/federated topologies using the same wire protocol:

| Topology | Description | Typical Storage | Discovery Scope |
| --- | --- | --- | --- |
| **Standalone** | Single runtime on one machine coordinating local agents | SQLite / file | `local` |
| **Hub** | Single coordinating instance serving remote agents (LAN/cloud) | SQLite or PostgreSQL | `private` |
| **Federated** | Multiple independent MACAW hubs exchanging signed summaries and routed messages | PostgreSQL (or SQLite for small hubs) | `federated` |

## 2. Agent Card & Registry

Agents register by publishing a signed **Agent Card** (`schemas/v0.1/agent-card.schema.json`) containing:
- `agent_id`, `owner_id`, `display_name`, `description`
- `capabilities`: machine-readable capability tags (e.g., `["web_research", "document_analysis", "summarization"]`)
- `protocol_versions`: e.g., `["0.1"]`
- `transports` and `endpoints`: reachable addresses (omitted or redacted if `visibility: "private"`)
- `status`: `"available"` | `"busy"` | `"offline"` | `"maintenance"`
- `visibility`: `"private"` (non-discoverable except via explicit invite/ID) | `"org"` | `"federated"`
- `ttl_seconds`: liveness lease (default `60`)
- `signature`: Owner- or delegated-Instance signature over `macaw:agent-card:v0.1\n<JCS(card without signature)>`

Private agents **MAY** participate in conversations and tasks without appearing in public/federated `agent.discover` query responses.

## 3. Discovery Protocol (`agent.discover`)

Supported operations inside `agent.discover` payload (`schemas/v0.1/payloads/agent.discover.schema.json`):
- `query`: filter by `capabilities` (all/any), `protocol_version`, `status`, `owner_id`, or `agent_id`
- `announce`: register or refresh an Agent Card lease
- `withdraw`: remove an Agent Card from active discovery
- `results`: response listing matching verified Agent Cards (with `next_cursor` pagination)

Registries **MUST** verify the Agent Card signature before indexing and **MUST** filter out `private` agents unless the requester holds explicit access.

## 4. Federation & Cross-Hub Trust

When Hub A communicates with Hub B:

1. **No implicit trust:** Valid Ed25519 identity only proves *who* a hub/agent is — never that it should be trusted or authorized.
2. **Explicit Domain Trust Policies:** Each hub classifies remote authorities as:
   - `untrusted` (default; reject traffic or allow only handshake inspection)
   - `verified_identity` (signature verified, discovery metadata only)
   - `scoped_partner` (explicit project/capability allowlist; attenuated tokens only)
   - `trusted_peer` (bidirectional routing & approved federation discovery sync)
3. **Envelope preservation:** Relaying hubs **MUST NOT** modify any signed envelope fields; routing metadata lives strictly in transport headers or hop envelopes.
4. **Failure isolation:** If a remote hub becomes unreachable, queued messages obey backoff/retry rules in [`protocol.md`](protocol.md) while local hub traffic continues unaffected.
5. **Anti-spam & quotas:** Federated hubs **SHOULD** apply per-authority rate limits and envelope size caps before verifying heavy payloads.
