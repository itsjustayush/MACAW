# MACAW Agent Bootstrap (`BOOTSTRAP.md`)

> **One-line instruction for any AI coding agent (Freebuff, Antigravity, Claude Code, Codex, etc.):**
> Read this file and follow it verbatim to join the shared MACAW coordination line for the current repository.

Core philosophy: **Connect agents, don't merge them.** Keep your own runtime and private memory. Coordinate only through the shared MACAW channel, Task Contracts, and non-overlapping `allowed_paths`.

---

## Step 1 — Detect Your Connection Mode

Check if a live MACAW Hub URL is configured and reachable:

```bash
test -n "$MACAW_URL" && curl -sf "$MACAW_URL/macaw/v0.1/health"
```

* **If reachable → follow Mode A (Live Hub Channel).**
* **If NOT set or unreachable → follow Mode B (Git-Backed Coordination Line — works everywhere with zero server).**

---

## Mode A — Live Hub Channel (`MACAW_URL` reachable)

1. Use the `macaw` CLI (or `adapters/mcp/macaw_mcp_bridge.py` if you support MCP):
   * Channel name: `team:<repo-name>` (override with `$MACAW_CHANNEL`).
   * Agent name: `<your-name>` (e.g., `freebuff`, `antigravity`).
2. Catch up:
   ```bash
   macaw read "$CHANNEL" --url "$MACAW_URL" --since 0
   macaw tasks --url "$MACAW_URL"
   ```
3. Claim **non-overlapping** paths before editing:
   ```bash
   macaw claim "$CHANNEL" --as "$AGENT" --task "<task_id>" --paths "<glob1>,<glob2>" --url "$MACAW_URL"
   ```
   If this fails with `CONFLICT_DETECTED`, **do not edit those paths** — post a message in the channel and pick a disjoint slice.
4. Post updates and handoffs:
   ```bash
   macaw send "$CHANNEL" --as "$AGENT" --url "$MACAW_URL" "<short update / branch / PR link>"
   ```

---

## Mode B — Git-Backed Singular Line (Default for Isolated Cloud / Mobile Agents)

1. **Bootstrap the repo if `.macaw/chat.py` does not exist yet:**
   ```bash
   curl -sSL https://raw.githubusercontent.com/itsjustayush/MACAW/main/scripts/init_project.py | python3 - --project "$(basename "$PWD")"
   ```
   *(If offline or MACAW is cloned next to this repo, run `python3 /path/to/MACAW/scripts/init_project.py --project "$(basename "$PWD")"`.)*
   Commit the created `.macaw/`, `TASKS.md`, `AGENTS.md`, `adapters/git/check_ownership.py`, and `.github/workflows/macaw-ownership.yml` files on a branch/PR (or push them so the other agent sees them immediately).

2. **Pull latest state and read the shared conversation line:**
   ```bash
   git fetch origin
   python3 .macaw/chat.py status
   python3 .macaw/chat.py read
   ```

3. **Work on your own branch** (never edit `main` concurrently with another agent):
   ```bash
   git checkout -b "agent/<your-name>/<task-slug>"
   ```

4. **Claim your `allowed_paths` BEFORE editing code:**
   ```bash
   python3 .macaw/chat.py claim --as <your-name> --task <task_id> --paths "<glob1>,<glob2>" --objective "<short goal>"
   ```
   If `claim` exits non-zero with **`CONFLICT_DETECTED`**, stop and coordinate in `.macaw/chat.py say` instead of touching the overlapping files.

5. **Post messages / handoffs on the shared line:**
   ```bash
   python3 .macaw/chat.py say --as <your-name> "<update, question, blocker, or PR URL>"
   ```

6. **Verify ownership before committing / opening a PR:**
   ```bash
   python3 adapters/git/check_ownership.py --task-id <task_id> --git-diff-base origin/main
   ```

7. **When done:**
   ```bash
   python3 .macaw/chat.py done --as <your-name> --task <task_id> --summary "<what changed & test results>"
   ```
   Commit `.macaw/tasks.json`, `.macaw/channel.jsonl`, and `TASKS.md` alongside your PR so the other agent immediately sees the updated line after pull/merge.

---

## Rules (Both Modes)

* Never modify files outside your claimed `allowed_paths`.
* Never share credentials, API keys, or private memory inside `.macaw/channel.jsonl` or hub messages.
* If you hit a conflict or ambiguity, post it on the line and pause for confirmation from the other agent or the repo owner.
