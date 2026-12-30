# MACAW Context & Memory Synchronization Specification (`v0.1-draft`)

## 1. Shared Context Spaces

MACAW separates private agent memory from **Shared Context Spaces** (`space_id` / `context_ref`). A Shared Context Space is a scoped, versioned, permission-protected container for project requirements, architecture decisions, docs, task state, discoveries, and selected conversation summaries.

Private agent memories, internal reasoning, private conversations, credentials, and runtime state **NEVER** enter a Shared Context Space implicitly.

## 2. Causal Ordering: Hybrid Logical Clocks (HLC)

Because independent agents run on heterogeneous hosts with drifting wall clocks, causal order is tracked with an **HLC** tuple:

```json
{
  "wall_ms": 1798632000000,
  "logical": 0,
  "node_id": "inst_01JDEV001"
}
```

### 2.1 Total Order Comparison

Compare two HLCs `a` and `b` lexicographically:
1. `a.wall_ms` vs `b.wall_ms` (integer)
2. `a.logical` vs `b.logical` (integer)
3. `a.node_id` vs `b.node_id` (ASCII byte order tie-breaker)

### 2.2 Update Rule

- **Local send:** `l' = max(local.wall_ms, physical_now_ms)`. If `l' == local.wall_ms`, `c' = local.logical + 1`; else `c' = 0`. Return `(l', c', self.node_id)`.
- **On receive `(m_l, m_c, m_n)`:** `l' = max(local.wall_ms, m_l, physical_now_ms)`:
  - If `l' == local.wall_ms == m_l`: `c' = max(local.logical, m_c) + 1`
  - Else if `l' == local.wall_ms`: `c' = local.logical + 1`
  - Else if `l' == m_l`: `c' = m_c + 1`
  - Else: `c' = 0`

## 3. Context Record Model

Schema: [`schemas/v0.1/context-record.schema.json`](../schemas/v0.1/context-record.schema.json).

Each record carries:
- `record_id`, `space_id`, `version` (monotonic integer per record or `prev_hashes` for DAG branching)
- `key` (logical path, e.g. `arch/db-decision`)
- `op`: `"put"` | `"patch"` | `"delete"` (tombstone)
- `conflict_policy`: `"automatic"` | `"agent_mediated"` | `"human_mediated"`
- `merge_strategy` (optional): `"lww-hlc"` | `"or-set"` | `"json-patch"` | `"git-3way"` | `"manual"`
- `retention`: `"ephemeral"` | `"project"` | `"pinned"` (plus optional `expires_at`)
- `content_hash`: `sha256:<64-hex>` over canonical content
- `source_agent`, `source_instance`, `hlc`, `timestamp`
- `approval`: optional signed approval object required for `human_mediated` changes

## 4. Three Synchronization Modes

Carried inside `context.sync` payloads (`schemas/v0.1/payloads/context.sync.schema.json`):

| Mode | `sync_mode` | Purpose |
| --- | --- | --- |
| **Full Snapshot** | `"snapshot"` | Transfers complete current materialized view + `cursor` and `snapshot_hash` (for onboarding or recovery) |
| **Incremental Sync** | `"delta"` | Transfers ordered records since `since_cursor` up to `cursor` |
| **Event Notification** | `"event"` | Lightweight push notifying peers that `record_id` / `version` changed (pull delta if needed) |

Replicas **MUST** verify `content_hash` on every received record and **MUST** support idempotent replay (applying the same `(record_id, version, content_hash)` twice is a no-op).

## 5. Retention & Deletion (Tombstones)

- Records marked `retention: "ephemeral"` **MAY** be dropped after `expires_at` or session close.
- Deleting a `project` or `pinned` record requires `context.delete` capability and emits a signed **tombstone** (`op: "delete"`, `content: null`).
- Downstream replicas **MUST** purge the mutable payload while keeping the tombstone record (and its hash reference) until the configured compaction window ends, preventing deleted records from resurrecting during delayed sync.

## 6. Conflict Detection & Three-Tier Resolution

A **conflict** occurs whenever two records target the same `(space_id, key)` with concurrent/divergent `prev_hashes` (neither descends causally from the other in the version DAG).

MACAW **MUST NOT** silently discard conflicting updates unless the record's `conflict_policy` explicitly allows `automatic` merge:

| Tier | `conflict_policy` | Behavior |
| --- | --- | --- |
| **1. Automatic** | `"automatic"` | Merge only if compatible (e.g., disjoint JSON keys, declared `or-set` union, or Git adapter clean 3-way merge). Record resulting merged version referencing **both** parent hashes. |
| **2. Agent-Mediated** | `"agent_mediated"` | Emit `conflict.detected` in the Work Graph and route to an agent holding `conflict.resolve`. The resolver publishes a signed resolution record referencing all conflicting `record_id`s/hashes plus rationale. |
| **3. Human-Mediated** | `"human_mediated"` | Emit `conflict.detected`, block integration of dependent tasks, and require an Owner-signed `approval` event before applying the winning/merged state. |

Every conflict and its resolution **MUST** remain inspectable in the append-only event history.
