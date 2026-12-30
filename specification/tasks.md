# MACAW Task Contracts, Workspaces & Work Graph Specification (`v0.1-draft`)

## 1. Event-Sourced Task Contracts

Rather than informal chat requests, MACAW formalizes delegated work as **Task Contracts** (`schemas/v0.1/task-contract.schema.json`).

A contract is created by an immutable `task.request` envelope and updated exclusively through immutable, signed `task.update` / `task.complete` lifecycle events. Current task state is derived by replaying those events in HLC order.

### 1.1 Contract Contents

- `contract_id`, `project_id`, `objective`
- `requester_agent`, `assigned_agent`
- `requirements` (string list), `constraints` (string list), `completion_conditions` (string list)
- `context_refs` (list of Shared Context Space / record refs)
- `workspace_ref` (optional workspace, branch, worktree, base `git_commit` — Git is an optional adapter, never mandatory)
- `allowed_paths` / `allowed_resources` (explicit ownership boundary)
- `dependencies` (list of upstream `contract_id`s)
- `deliverables` (expected outputs with type/path/hash)
- `deadline` (optional RFC 3339 UTC)

## 2. Task Lifecycle State Machine

```mermaid
stateDiagram-v2
    [*] --> PROPOSED
    PROPOSED --> REVIEWED: assignee/reviewer reviews
    PROPOSED --> ACCEPTED: direct accept
    PROPOSED --> REJECTED: decline with reason
    PROPOSED --> CANCELLED: requester cancels
    REVIEWED --> ACCEPTED: accepted
    REVIEWED --> REJECTED: declined
    REVIEWED --> CANCELLED: cancelled
    ACCEPTED --> IN_PROGRESS: work started
    ACCEPTED --> BLOCKED: dependency/info blocker
    ACCEPTED --> CANCELLED: cancelled
    IN_PROGRESS --> BLOCKED: blocker encountered
    BLOCKED --> IN_PROGRESS: blocker resolved
    BLOCKED --> CANCELLED: cancelled
    IN_PROGRESS --> COMPLETED: deliverables submitted
    IN_PROGRESS --> CANCELLED: cancelled
    COMPLETED --> INTEGRATED: verified & integrated
    COMPLETED --> IN_PROGRESS: revision requested
    COMPLETED --> CANCELLED: abandoned
    REJECTED --> [*]
    CANCELLED --> [*]
    INTEGRATED --> [*]
```

### 2.1 Allowed Transitions & Authorized Roles

| From | To | Authorized Actor |
| --- | --- | --- |
| *(none)* | `PROPOSED` | Requester with `task.delegate` |
| `PROPOSED` | `REVIEWED`, `ACCEPTED`, `REJECTED` | Assignee (or designated reviewer) with `task.receive` |
| `REVIEWED` | `ACCEPTED`, `REJECTED` | Assignee / requester |
| `ACCEPTED` | `IN_PROGRESS`, `BLOCKED` | Assignee |
| `IN_PROGRESS` | `BLOCKED`, `COMPLETED` | Assignee (`COMPLETED` uses `task.complete` with deliverable hashes) |
| `BLOCKED` | `IN_PROGRESS` | Assignee (or orchestrator resolving blocker) |
| `COMPLETED` | `INTEGRATED` | Requester / integrator with `task.integrate` |
| `COMPLETED` | `IN_PROGRESS` | Requester / reviewer (reopen with reason) |
| `PROPOSED`, `REVIEWED`, `ACCEPTED`, `IN_PROGRESS`, `BLOCKED`, `COMPLETED` | `CANCELLED` | Requester or project admin |

Any transition not listed above **MUST** be rejected with `INVALID_TRANSITION`. Terminal states (`REJECTED`, `CANCELLED`, `INTEGRATED`) **MUST NOT** transition further.

## 3. Workspace & File Ownership

Inspired by CodeRelay and T3 Code, MACAW supports explicit ownership declarations to avoid accidental interference when multiple agents edit the same project concurrently:

- Workspaces declare `owner_agent`, `project_id`, `allowed_paths`, and optional `vcs` metadata (`type: "git"`, `repo`, `branch`, `worktree`, `base_commit`).
- Runtimes **SHOULD** reject or flag overlapping active write claims (`allowed_paths` intersection across two `IN_PROGRESS` tasks) with `CONFLICT_DETECTED`.
- Git integration lives exclusively in `adapters/git/` so non-code workflows require zero Git dependency.

## 4. Work Graph Data Model

The **MACAW Work Graph** is a directed labeled property graph projected from the append-only event log (schema: [`schemas/v0.1/work-graph-node.schema.json`](../schemas/v0.1/work-graph-node.schema.json)).

### 4.1 Node Types

`project`, `agent`, `task`, `resource`, `decision`, `deliverable`, `event`, `conflict`

### 4.2 Standard Edge Types

| Edge | Source → Target | Meaning |
| --- | --- | --- |
| `owns` | `agent`/`owner` → `project`/`resource`/`task` | Ownership responsibility |
| `assigned_to` | `task` → `agent` | Execution assignment |
| `depends_on` | `task` → `task`/`resource` | Execution prerequisite |
| `blocks` | `conflict`/`task`/`decision` → `task` | Prevents progress/integration |
| `references` | `task`/`decision` → `resource`/`event` | Contextual link |
| `produces` | `task` → `deliverable` | Output artifact |
| `supersedes` | `decision`/`deliverable` → `decision`/`deliverable` | Replacement history |
| `conflicts_with` | `resource`/`decision`/`event` → `resource`/`decision`/`event` | Active or historical conflict |
| `triggered_by` | `event`/`task` → `event` | Causal provenance |

The Work Graph **MUST** be reconstructible deterministically by replaying the underlying event log (allowing SQLite/PostgreSQL projections to be rebuilt cleanly).
