#!/usr/bin/env python3
"""End-to-end test for scripts/init_project.py and .macaw/chat.py on a fresh mock Veyro repo."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def main() -> int:
    with tempfile.TemporaryDirectory() as tmp:
        veyro = Path(tmp) / "veyro"
        veyro.mkdir()
        (veyro / "AGENTS.md").write_text("# Veyro Rules\nKeep compiler fast.\n", encoding="utf-8")

        # 1. Bootstrap Veyro repo
        r = subprocess.run(
            [sys.executable, str(ROOT / "scripts" / "init_project.py"), "--project", "veyro", "--target", str(veyro)],
            capture_output=True, text=True, check=True,
        )
        assert "MACAW initialized for 'veyro'" in r.stdout
        assert (veyro / ".macaw" / "chat.py").exists()
        assert (veyro / ".macaw" / "channel.jsonl").exists()
        assert (veyro / ".macaw" / "tasks.json").exists()
        assert (veyro / "adapters" / "git" / "check_ownership.py").exists()
        assert (veyro / ".github" / "workflows" / "macaw-ownership.yml").exists()
        agents_text = (veyro / "AGENTS.md").read_text(encoding="utf-8")
        assert "Keep compiler fast." in agents_text and "## MACAW Multi-Agent Coordination" in agents_text
        print("[PASS] init_project.py bootstrapped mock Veyro repo cleanly")

        # 2. Freebuff claims compiler/** & posts a message
        subprocess.run(
            [sys.executable, ".macaw/chat.py", "claim", "--as", "freebuff", "--task", "t_compiler", "--paths", "compiler/**"],
            cwd=str(veyro), check=True, capture_output=True, text=True,
        )
        subprocess.run(
            [sys.executable, ".macaw/chat.py", "say", "--as", "freebuff", "Started lexer refactor; runtime/ is free."],
            cwd=str(veyro), check=True, capture_output=True, text=True,
        )

        # 3. Antigravity tries overlapping compiler/parser.py -> MUST fail with CONFLICT_DETECTED
        ov = subprocess.run(
            [sys.executable, ".macaw/chat.py", "claim", "--as", "antigravity", "--task", "t_bad", "--paths", "compiler/parser.py"],
            cwd=str(veyro), capture_output=True, text=True,
        )
        assert ov.returncode != 0 and "CONFLICT_DETECTED" in ov.stderr, f"expected conflict: {ov.stderr}"
        print("[PASS] chat.py claim rejected overlapping paths (CONFLICT_DETECTED)")

        # 4. Antigravity claims disjoint runtime/**, replies, checks ownership, and marks done
        subprocess.run(
            [sys.executable, ".macaw/chat.py", "claim", "--as", "antigravity", "--task", "t_runtime", "--paths", "runtime/**"],
            cwd=str(veyro), check=True, capture_output=True, text=True,
        )
        subprocess.run(
            [sys.executable, ".macaw/chat.py", "say", "--as", "antigravity", "Taking runtime/**; will open PR when green."],
            cwd=str(veyro), check=True, capture_output=True, text=True,
        )
        subprocess.run(
            [sys.executable, "adapters/git/check_ownership.py"],
            cwd=str(veyro), check=True, capture_output=True, text=True,
        )
        subprocess.run(
            [sys.executable, "adapters/git/check_ownership.py", "--task-id", "t_runtime", "--changed-files", "runtime/vm.py"],
            cwd=str(veyro), check=True, capture_output=True, text=True,
        )
        bad_diff = subprocess.run(
            [sys.executable, "adapters/git/check_ownership.py", "--task-id", "t_runtime", "--changed-files", "compiler/lexer.py"],
            cwd=str(veyro), capture_output=True, text=True,
        )
        assert bad_diff.returncode != 0 and "PERMISSION_DENIED" in bad_diff.stderr
        subprocess.run(
            [sys.executable, ".macaw/chat.py", "done", "--as", "antigravity", "--task", "t_runtime", "--summary", "VM tests green"],
            cwd=str(veyro), check=True, capture_output=True, text=True,
        )

        # 5. Read shared line transcript
        rd = subprocess.run(
            [sys.executable, ".macaw/chat.py", "read", "--json"],
            cwd=str(veyro), capture_output=True, text=True, check=True,
        )
        entries = [json.loads(line) for line in rd.stdout.strip().splitlines()]
        assert len(entries) == 6, f"expected 6 entries, got {len(entries)}"
        assert any(e["sender"] == "agent.local/freebuff" for e in entries)
        assert any(e["sender"] == "agent.local/antigravity" for e in entries)
        print("[PASS] Shared .macaw/channel.jsonl transcript & ownership checks passed")

        # 6. Idempotency: running init_project.py again must NOT wipe tasks or duplicate AGENTS block
        subprocess.run(
            [sys.executable, str(ROOT / "scripts" / "init_project.py"), "--project", "veyro", "--target", str(veyro)],
            capture_output=True, text=True, check=True,
        )
        tasks_after = json.loads((veyro / ".macaw" / "tasks.json").read_text(encoding="utf-8"))
        assert len(tasks_after["tasks"]) == 2
        assert (veyro / "AGENTS.md").read_text(encoding="utf-8").count("## MACAW Multi-Agent Coordination") == 1
        print("[PASS] init_project.py is safe and idempotent")

        print("\nAll bootstrap tests passed!")
        return 0


if __name__ == "__main__":
    sys.exit(main())
