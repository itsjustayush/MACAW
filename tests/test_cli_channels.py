#!/usr/bin/env python3
"""End-to-end test for the pure-terminal `macaw` CLI A2A channels workflow."""

from __future__ import annotations

import json
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def wait_for_health(url: str, timeout: float = 5.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(f"{url}/macaw/v0.1/health", timeout=1.0) as resp:
                if resp.status == 200:
                    return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f"macaw serve failed to start at {url}")


def main() -> int:
    port = free_port()
    addr = f"127.0.0.1:{port}"
    url = f"http://{addr}"

    with tempfile.TemporaryDirectory() as tmp:
        bin_path = str(Path(tmp) / "macaw")
        subprocess.run(
            ["go", "build", "-o", bin_path, "./cmd/macaw"],
            cwd=str(ROOT / "core"),
            check=True,
        )
        srv = subprocess.Popen(
            [bin_path, "serve", "--addr", addr, "--trust-test-owner"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        try:
            wait_for_health(url)

            # 1. Create channel & list
            r = subprocess.run([bin_path, "channel", "create", "dev-room", "--url", url, "--topic", "Split repo work"], capture_output=True, text=True, check=True)
            assert "team:dev-room" in r.stdout
            rl = subprocess.run([bin_path, "channel", "list", "--url", url], capture_output=True, text=True, check=True)
            assert "team:dev-room" in rl.stdout
            print("[PASS] macaw channel create & list")

            # 2. Two agents converse via terminal send
            subprocess.run([bin_path, "send", "dev-room", "--as", "freebuff", "--url", url, "Starting docs"], check=True, capture_output=True, text=True)
            subprocess.run([bin_path, "send", "dev-room", "--as", "antigravity", "--url", url, "Starting core refactor"], check=True, capture_output=True, text=True)
            rr = subprocess.run([bin_path, "read", "dev-room", "--url", url, "--json"], capture_output=True, text=True, check=True)
            lines = [json.loads(line) for line in rr.stdout.strip().splitlines() if line.strip()]
            assert len(lines) == 2
            assert lines[0]["envelope"]["sender"] == "agent.local/freebuff"
            assert lines[1]["envelope"]["sender"] == "agent.local/antigravity"
            print("[PASS] macaw send & read --json transcript")

            # 3. Path claim + overlap conflict rejection + disjoint claim success
            subprocess.run([bin_path, "claim", "dev-room", "--as", "antigravity", "--task", "t_core", "--paths", "core/identity/**", "--url", url], check=True, capture_output=True, text=True)
            rc = subprocess.run([bin_path, "claim", "dev-room", "--as", "freebuff", "--task", "t_bad", "--paths", "core/**", "--url", url], capture_output=True, text=True)
            assert rc.returncode != 0 and "CONFLICT_DETECTED" in rc.stderr, f"expected conflict: {rc.returncode} {rc.stderr}"
            subprocess.run([bin_path, "claim", "dev-room", "--as", "freebuff", "--task", "t_docs", "--paths", "docs/**", "--url", url], check=True, capture_output=True, text=True)
            print("[PASS] macaw claim enforces allowed_paths CONFLICT_DETECTED")

            # 4. Tasks & conflicts CLI views
            rt = subprocess.run([bin_path, "tasks", "--url", url], capture_output=True, text=True, check=True)
            assert "t_core" in rt.stdout and "t_docs" in rt.stdout
            rcf = subprocess.run([bin_path, "conflicts", "--url", url], capture_output=True, text=True, check=True)
            assert "path_overlap" in rcf.stdout
            print("[PASS] macaw tasks & conflicts views")

            print("\nAll pure-terminal `macaw` CLI channel tests passed!")
            return 0
        finally:
            srv.terminate()
            try:
                srv.wait(timeout=3)
            except subprocess.TimeoutExpired:
                srv.kill()


if __name__ == "__main__":
    sys.exit(main())
