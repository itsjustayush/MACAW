#!/usr/bin/env python3
"""End-to-end tests for M6 adapters: MCP stdio bridge, Ollama (--mock), and OpenAI-compat (--mock)."""

from __future__ import annotations

import json
import os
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
    raise RuntimeError(f"macaw serve failed at {url}")


def main() -> int:
    port = free_port()
    addr = f"127.0.0.1:{port}"
    url = f"http://{addr}"

    with tempfile.TemporaryDirectory() as tmp:
        bin_path = str(Path(tmp) / "macaw")
        subprocess.run(["go", "build", "-o", bin_path, "./cmd/macaw"], cwd=str(ROOT / "core"), check=True)
        srv = subprocess.Popen(
            [bin_path, "serve", "--addr", addr, "--trust-test-owner"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        try:
            wait_for_health(url)
            subprocess.run([bin_path, "channel", "create", "m6-room", "--url", url, "--topic", "Adapters test"], check=True, capture_output=True)

            # 1. MCP stdio JSON-RPC 2.0 bridge
            mcp_env = dict(os.environ, MACAW_URL=url, MACAW_AGENT="agent.local/mcp-test")
            requests = [
                {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
                {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {"name": "macaw_channel_send", "arguments": {"channel": "m6-room", "content": "Hello from MCP"}},
                },
                {
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "tools/call",
                    "params": {"name": "macaw_claim_paths", "arguments": {"channel": "m6-room", "task_id": "t_mcp", "allowed_paths": ["adapters/mcp/**"]}},
                },
                {
                    "jsonrpc": "2.0",
                    "id": 5,
                    "method": "tools/call",
                    "params": {"name": "macaw_get_graph", "arguments": {"project_id": "project_macaw"}},
                },
            ]
            payload = "\n".join(json.dumps(r) for r in requests) + "\n"
            mcp_proc = subprocess.run(
                [sys.executable, str(ROOT / "adapters" / "mcp" / "macaw_mcp_bridge.py")],
                input=payload,
                capture_output=True,
                text=True,
                env=mcp_env,
                check=True,
            )
            responses = [json.loads(line) for line in mcp_proc.stdout.strip().splitlines()]
            assert len(responses) == 5, f"expected 5 MCP responses, got {len(responses)}"
            assert len(responses[1]["result"]["tools"]) == 7
            assert not responses[2]["result"]["isError"]
            assert not responses[3]["result"]["isError"]
            assert "t_mcp" in responses[4]["result"]["content"][0]["text"]
            print("[PASS] MCP stdio bridge (initialize, tools/list, send, claim_paths, graph)")

            # 2. Ollama adapter (--mock --once) replies live to MCP message
            ol = subprocess.run(
                [sys.executable, str(ROOT / "adapters" / "ollama" / "ollama_agent.py"), "--url", url, "--channel", "m6-room", "--mock", "--once"],
                capture_output=True,
                text=True,
                timeout=10,
                check=True,
            )
            assert "replied to seq=" in ol.stdout
            print("[PASS] Ollama adapter (--mock) replied live in channel")

            # 3. OpenAI-compatible adapter (--mock --once) replies live in channel
            oa = subprocess.run(
                [sys.executable, str(ROOT / "adapters" / "openai" / "openai_agent.py"), "--url", url, "--channel", "m6-room", "--mock", "--once"],
                capture_output=True,
                text=True,
                timeout=10,
                check=True,
            )
            assert "replied to seq=" in oa.stdout
            print("[PASS] OpenAI-compatible adapter (--mock) replied live in channel")

            # Verify transcript has messages from MCP, Ollama, and OpenAI adapters
            rr = subprocess.run([bin_path, "read", "m6-room", "--url", url, "--json"], capture_output=True, text=True, check=True)
            senders = [json.loads(line)["envelope"]["sender"] for line in rr.stdout.strip().splitlines()]
            assert "agent.local/mcp-test" in senders
            assert "agent.local/ollama-qa" in senders
            assert "agent.local/openai-agent" in senders
            print("[PASS] Channel transcript contains MCP + Ollama + OpenAI adapter replies")

            # 4. macaw peer CLI commands
            subprocess.run([bin_path, "peer", "add", "hub_remote", "--peer-url", "http://127.0.0.1:9999", "--trust", "verified_identity", "--url", url], check=True, capture_output=True)
            pl = subprocess.run([bin_path, "peer", "list", "--url", url], capture_output=True, text=True, check=True)
            assert "hub_remote" in pl.stdout and "verified_identity" in pl.stdout
            print("[PASS] macaw peer add & list")

            print("\nAll M6 adapter & peer CLI tests passed!")
            return 0
        finally:
            srv.terminate()
            srv.wait(timeout=3)


if __name__ == "__main__":
    sys.exit(main())
