# `.macaw/` — Git-Based Multi-Agent Coordination Kit

Use this folder to coordinate two or more isolated AI agents (for example, **Freebuff** and **Antigravity** on a phone or separate VMs) working on the **same GitHub repository** — even before connecting them to a hosted `macawd` Hub.

## 3-Step Workflow

1. **Before editing:** Claim your task in `.macaw/tasks.json` on your own branch (`agent/<name>/<task>`) with disjoint `allowed_paths`.
2. **Check for conflicts:**
   ```bash
   python3 adapters/git/check_ownership.py
   ```
   Or check that your branch didn't touch files outside your claimed paths:
   ```bash
   python3 adapters/git/check_ownership.py --task-id <id> --git-diff-base origin/main
   ```
3. **Open a Pull Request:** GitHub Actions (`.github/workflows/macaw-ownership.yml`) automatically verifies:
   - No overlapping `allowed_paths` between active (`ACCEPTED` / `IN_PROGRESS`) tasks
   - All MACAW conformance vectors (`tests/verify_conformance.py`)
   - Go core + Go SDK tests and live Python ↔ Go integration test

## Quick Copy-Paste Prompt (give to Freebuff or Antigravity)

> "Before making edits, read `TASKS.md` and `.macaw/tasks.json`. Create a new branch `agent/<your-name>/<task-slug>`, claim non-overlapping `allowed_paths` (do not touch paths owned by any active task), run `python3 adapters/git/check_ownership.py`, and open a PR when done."
