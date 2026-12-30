#!/usr/bin/env python3
"""Zero-dependency MACAW bootstrapper for any Git repository (e.g., Veyro).

Installs a Git-backed single coordination line (.macaw/channel.jsonl + chat.py),
Task Contract ledger (.macaw/tasks.json + TASKS.md), ownership checker
(adapters/git/check_ownership.py), PR CI check, and AGENTS.md hook so future
agent sessions adopt MACAW automatically with minimal prompting.

Usage:
    python3 scripts/init_project.py --project veyro --target /path/to/veyro
    curl -sSL https://raw.githubusercontent.com/itsjustayush/MACAW/main/scripts/init_project.py | python3 - --project veyro
"""

from __future__ import annotations

import argparse
import json
import sys
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

RAW_BASE = "https://raw.githubusercontent.com/itsjustayush/MACAW/main"

CHAT_PY = '''#!/usr/bin/env python3
"""Zero-dependency Git-backed MACAW single-line channel & task claim CLI."""

from __future__ import annotations

import argparse
import importlib.util
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MACAW_DIR = ROOT / ".macaw"
TASKS_FILE = MACAW_DIR / "tasks.json"
CHANNEL_FILE = MACAW_DIR / "channel.jsonl"
CHECKER_FILE = ROOT / "adapters" / "git" / "check_ownership.py"


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def normalize_agent(name: str) -> str:
    s = name.strip()
    return s if s.startswith("agent.") else f"agent.local/{s.lower().replace(' ', '-')}"


def load_tasks() -> dict:
    if not TASKS_FILE.exists():
        return {"protocol": "macaw", "version": "0.1", "project_id": f"project_{ROOT.name.lower()}", "updated_at": utc_now(), "tasks": []}
    return json.loads(TASKS_FILE.read_text(encoding="utf-8"))


def save_tasks(data: dict) -> None:
    data["updated_at"] = utc_now()
    TASKS_FILE.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\\n", encoding="utf-8")


def append_channel(sender: str, msg_type: str, content: str, extra: dict | None = None) -> dict:
    MACAW_DIR.mkdir(parents=True, exist_ok=True)
    seq = 0
    if CHANNEL_FILE.exists():
        for line in CHANNEL_FILE.read_text(encoding="utf-8").splitlines():
            if line.strip():
                try:
                    seq = max(seq, int(json.loads(line).get("seq", 0)))
                except json.JSONDecodeError:
                    pass
    entry = {
        "seq": seq + 1,
        "protocol": "macaw",
        "version": "0.1",
        "type": msg_type,
        "sender": normalize_agent(sender),
        "timestamp": utc_now(),
        "content": content,
    }
    if extra:
        entry.update(extra)
    with CHANNEL_FILE.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(entry, ensure_ascii=False) + "\\n")
    return entry


def load_checker():
    spec = importlib.util.spec_from_file_location("check_ownership", CHECKER_FILE)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Could not load {CHECKER_FILE}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def cmd_read(args: argparse.Namespace) -> int:
    if not CHANNEL_FILE.exists():
        print("(channel is empty)")
        return 0
    lines = [json.loads(l) for l in CHANNEL_FILE.read_text(encoding="utf-8").splitlines() if l.strip()]
    for entry in lines:
        if entry.get("seq", 0) <= args.since:
            continue
        if args.json:
            print(json.dumps(entry, ensure_ascii=False))
        else:
            print(f"[{entry.get('seq')}] {entry.get('timestamp')} {entry.get('sender')} ({entry.get('type')}): {entry.get('content')}")
    return 0


def cmd_say(args: argparse.Namespace) -> int:
    text = " ".join(args.message).strip()
    if not text:
        text = sys.stdin.read().strip()
    if not text:
        print("error: empty message", file=sys.stderr)
        return 1
    entry = append_channel(args.agent, "message", text)
    print(f"posted [{entry['seq']}] as {entry['sender']}")
    return 0


def cmd_claim(args: argparse.Namespace) -> int:
    data = load_tasks()
    paths = [p.strip() for p in args.paths.split(",") if p.strip()]
    if not paths:
        print("error: --paths must be non-empty", file=sys.stderr)
        return 1
    new_task = {
        "contract_id": args.task,
        "project_id": data.get("project_id", f"project_{ROOT.name.lower()}"),
        "objective": args.objective or f"Work on {paths}",
        "requester_agent": normalize_agent(args.agent),
        "assigned_agent": normalize_agent(args.agent),
        "branch": args.branch or f"agent/{args.agent.lower()}/{args.task}",
        "status": "IN_PROGRESS",
        "allowed_paths": paths,
        "deliverables": [args.task],
    }
    candidate = {**data, "tasks": [*data.get("tasks", []), new_task]}
    checker = load_checker()
    errs = checker.validate_tasks_file(candidate)
    if errs:
        for e in errs:
            print(f"[FAIL] {e}", file=sys.stderr)
        return 1
    save_tasks(candidate)
    append_channel(args.agent, "task.claim", f"Claimed {args.task} paths={paths} branch={new_task['branch']}", {"contract_id": args.task, "allowed_paths": paths})
    print(f"claimed {args.task} for {new_task['assigned_agent']} paths={paths}")
    return 0


def cmd_done(args: argparse.Namespace) -> int:
    data = load_tasks()
    found = False
    for t in data.get("tasks", []):
        if t.get("contract_id") == args.task:
            t["status"] = args.status
            found = True
            break
    if not found:
        print(f"error: task not found: {args.task}", file=sys.stderr)
        return 1
    save_tasks(data)
    append_channel(args.agent, "task.complete", f"{args.task} -> {args.status}: {args.summary}", {"contract_id": args.task, "status": args.status})
    print(f"updated {args.task} -> {args.status}")
    return 0


def cmd_status(_: argparse.Namespace) -> int:
    data = load_tasks()
    tasks = data.get("tasks", [])
    print(f"Project: {data.get('project_id')} | Tasks: {len(tasks)}")
    for t in tasks:
        print(f"  {t['contract_id']:<24} {t['status']:<12} {t['assigned_agent']:<26} paths={t['allowed_paths']}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="MACAW Git-backed coordination line")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_read = sub.add_parser("read")
    p_read.add_argument("--since", type=int, default=0)
    p_read.add_argument("--json", action="store_true")
    p_read.set_defaults(func=cmd_read)

    p_say = sub.add_parser("say")
    p_say.add_argument("--as", dest="agent", required=True)
    p_say.add_argument("message", nargs="*")
    p_say.set_defaults(func=cmd_say)

    p_claim = sub.add_parser("claim")
    p_claim.add_argument("--as", dest="agent", required=True)
    p_claim.add_argument("--task", required=True)
    p_claim.add_argument("--paths", required=True)
    p_claim.add_argument("--objective", default="")
    p_claim.add_argument("--branch", default="")
    p_claim.set_defaults(func=cmd_claim)

    p_done = sub.add_parser("done")
    p_done.add_argument("--as", dest="agent", required=True)
    p_done.add_argument("--task", required=True)
    p_done.add_argument("--summary", default="Completed")
    p_done.add_argument("--status", choices=["COMPLETED", "INTEGRATED", "BLOCKED", "CANCELLED"], default="COMPLETED")
    p_done.set_defaults(func=cmd_done)

    p_status = sub.add_parser("status")
    p_status.set_defaults(func=cmd_status)

    args = parser.parse_args()
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
'''

MACAW_WORKFLOW = """name: MACAW Ownership Check

on:
  push:
    branches: [main]
  pull_request:
    branches: [main]

jobs:
  ownership:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - name: Check task ownership & allowed_paths conflicts
        run: python3 adapters/git/check_ownership.py
"""

AGENTS_BLOCK = """
## MACAW Multi-Agent Coordination

This repository uses **MACAW** so isolated AI agents (e.g., Freebuff, Antigravity) share one coordination line without overwriting each other's files.

Before editing code:
1. Run `python3 .macaw/chat.py status` and `python3 .macaw/chat.py read`.
2. Work on your own branch (`agent/<your-name>/<task-slug>`).
3. Claim disjoint paths: `python3 .macaw/chat.py claim --as <your-name> --task <id> --paths "<glob1>,<glob2>"` (stops with `CONFLICT_DETECTED` if overlapping).
4. Post updates/handoffs on the line: `python3 .macaw/chat.py say --as <your-name> "<update>"`.
5. Verify before PR: `python3 adapters/git/check_ownership.py --task-id <id> --git-diff-base origin/main`.
6. Mark complete when ready: `python3 .macaw/chat.py done --as <your-name> --task <id> --summary "<summary>"`.

Full protocol: https://raw.githubusercontent.com/itsjustayush/MACAW/main/BOOTSTRAP.md
"""

MACAW_README = """# `.macaw/` — Shared Multi-Agent Coordination Line

* `channel.jsonl` — Single append-only conversation line shared by all agents.
* `tasks.json` — Active and completed Task Contracts (`allowed_paths` ownership locks).
* `chat.py` — Zero-dependency CLI (`status`, `read`, `say`, `claim`, `done`).

Quick start:
```bash
python3 .macaw/chat.py read
python3 .macaw/chat.py claim --as <agent> --task <id> --paths "<glob>"
python3 .macaw/chat.py say --as <agent> "Working on <task>"
python3 .macaw/chat.py done --as <agent> --task <id> --summary "PR opened"
```
"""


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def load_ownership_checker() -> str:
    local_candidate = Path(__file__).resolve().parent.parent / "adapters" / "git" / "check_ownership.py"
    if local_candidate.exists():
        return local_candidate.read_text(encoding="utf-8")
    with urllib.request.urlopen(f"{RAW_BASE}/adapters/git/check_ownership.py", timeout=15.0) as resp:
        return resp.read().decode("utf-8")


def write_if_missing(path: Path, content: str, executable: bool = False) -> bool:
    if path.exists():
        return False
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    if executable:
        path.chmod(0o755)
    return True


def main() -> int:
    parser = argparse.ArgumentParser(description="Bootstrap MACAW coordination into any Git repo")
    parser.add_argument("--project", required=True, help="Project name (e.g., veyro)")
    parser.add_argument("--target", default=".", help="Target repository path")
    args = parser.parse_args()

    target = Path(args.target).resolve()
    project_slug = args.project.lower().replace(" ", "_")
    project_id = project_slug if project_slug.startswith("project_") else f"project_{project_slug}"

    created = []

    if write_if_missing(target / ".macaw" / "README.md", MACAW_README):
        created.append(".macaw/README.md")
    if write_if_missing(target / ".macaw" / "chat.py", CHAT_PY, executable=True):
        created.append(".macaw/chat.py")
    if write_if_missing(
        target / ".macaw" / "tasks.json",
        json.dumps(
            {
                "protocol": "macaw",
                "version": "0.1",
                "project_id": project_id,
                "updated_at": utc_now(),
                "tasks": [],
            },
            indent=2,
        )
        + "\n",
    ):
        created.append(".macaw/tasks.json")
    if write_if_missing(
        target / ".macaw" / "channel.jsonl",
        json.dumps(
            {
                "seq": 1,
                "protocol": "macaw",
                "version": "0.1",
                "type": "event.publish",
                "sender": "agent.local/macaw-bootstrap",
                "timestamp": utc_now(),
                "content": f"MACAW coordination line initialized for team:{project_slug}.",
            }
        )
        + "\n",
    ):
        created.append(".macaw/channel.jsonl")

    checker_text = load_ownership_checker()
    if write_if_missing(target / "adapters" / "git" / "check_ownership.py", checker_text, executable=True):
        created.append("adapters/git/check_ownership.py")

    if write_if_missing(target / ".github" / "workflows" / "macaw-ownership.yml", MACAW_WORKFLOW):
        created.append(".github/workflows/macaw-ownership.yml")

    tasks_md = f"""# {args.project} — MACAW Task Board

Shared coordination board backed by [`.macaw/tasks.json`](.macaw/tasks.json) and conversation line [`.macaw/channel.jsonl`](.macaw/channel.jsonl).

```bash
python3 .macaw/chat.py status
python3 .macaw/chat.py read
python3 .macaw/chat.py claim --as <agent> --task <id> --paths "<glob>"
python3 .macaw/chat.py say --as <agent> "<update>"
```
"""
    if write_if_missing(target / "TASKS.md", tasks_md):
        created.append("TASKS.md")

    agents_md = target / "AGENTS.md"
    if not agents_md.exists():
        agents_md.write_text(f"# AGENTS.md\n{AGENTS_BLOCK}", encoding="utf-8")
        created.append("AGENTS.md")
    else:
        existing = agents_md.read_text(encoding="utf-8")
        if "## MACAW Multi-Agent Coordination" not in existing:
            agents_md.write_text(existing.rstrip() + "\n" + AGENTS_BLOCK, encoding="utf-8")
            created.append("AGENTS.md (appended MACAW section)")

    print(f"MACAW initialized for '{args.project}' at {target}")
    for item in created:
        print(f"  + {item}")
    if not created:
        print("  (already initialized — no existing files overwritten)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
