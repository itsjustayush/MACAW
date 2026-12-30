# MACAW Task Ownership Board

Human-readable view of [`.macaw/tasks.json`](.macaw/tasks.json). Before editing code on a shared branch or opening a PR from **Freebuff**, **Antigravity**, or another agent, make sure your claimed `allowed_paths` do not overlap any `ACCEPTED` or `IN_PROGRESS` task.

See [`.macaw/README.md`](.macaw/README.md) for the 3-step workflow and copy-paste agent prompt.

| Contract ID | Agent | Status | Branch | Allowed Paths |
| --- | --- | --- | --- | --- |
| `task_m1_spec_schemas` | `agent.local/antigravity` | `INTEGRATED` | `main` | `specification/**`, `schemas/**`, `conformance/**`, `tests/**` |
| `task_m2_m3_runtime_sdks` | `agent.local/antigravity` | `INTEGRATED` | `main` | `core/**`, `sdk/python/**`, `sdk/go/**`, `examples/**` |

## Good Unclaimed Slices for Parallel Work

| Suggested Path | Idea |
| --- | --- |
| `sdk/javascript/**` | TypeScript/JS SDK matching `conformance/v0.1/` |
| `sdk/rust/**` | Rust SDK matching `conformance/v0.1/` |
| `adapters/mcp/**` | MCP tool bridge adapter |
| `adapters/ollama/**` | Local Ollama model runner adapter |
| `docs/**` | Guides, diagrams, onboarding docs |

Verify ownership locally anytime:

```bash
python3 adapters/git/check_ownership.py
```
