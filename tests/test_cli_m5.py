#!/usr/bin/env python3
"""End-to-end M5 CLI test: keygen, hardened bearer auth, WAL restart persistence, graph, and resolve."""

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


def start_server(bin_path: str, addr: str, data_dir: str, owner_key: str, token: str) -> subprocess.Popen[bytes]:
    env = dict(os.environ)
    env["MACAW_HUB_TOKEN"] = token
    return subprocess.Popen(
        [
            bin_path, "serve",
            "--addr", addr,
            "--data-dir", data_dir,
            "--trust-owner-file", owner_key,
            "--trust-test-owner=false",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
    )


def main() -> int:
    with tempfile.TemporaryDirectory() as tmp:
        bin_path = str(Path(tmp) / "macaw")
        owner_key = str(Path(tmp) / "owner.key")
        data_dir = str(Path(tmp) / "data")
        token = "m5-test-bearer-secret"
        port = free_port()
        addr = f"127.0.0.1:{port}"
        url = f"http://{addr}"

        subprocess.run(["go", "build", "-o", bin_path, "./cmd/macaw"], cwd=str(ROOT / "core"), check=True)

        # 1. Generate real Ed25519 owner key (0600)
        kg = subprocess.run([bin_path, "keygen", "--owner", "owner.local/ayush", "--out", owner_key], capture_output=True, text=True, check=True)
        assert "owner.local/ayush" in kg.stdout
        mode = oct(os.stat(owner_key).st_mode & 0o777)
        assert mode == "0o600", f"expected 0600 perms, got {mode}"
        print("[PASS] macaw keygen creates 0600 Ed25519 keyfile")

        # 2. Boot hardened server (real owner key + bearer token + WAL persistence)
        srv = start_server(bin_path, addr, data_dir, owner_key, token)
        try:
            wait_for_health(url)

            # Reject missing token
            no_tok = subprocess.run([bin_path, "channel", "list", "--url", url], capture_output=True, text=True)
            assert no_tok.returncode != 0 and "401" in no_tok.stderr, f"expected 401: {no_tok.stderr}"

            # Reject test-only key (trust-test-owner=false)
            bad_key = subprocess.run([bin_path, "send", "veyro", "--as", "freebuff", "--url", url, "--token", token, "nope"], capture_output=True, text=True)
            assert bad_key.returncode != 0 and "untrusted" in bad_key.stderr, f"expected untrusted owner reject: {bad_key.stderr}"
            print("[PASS] Hardened server rejects missing token & test-only owner key")

            # Create channel, send, claim using real owner key
            subprocess.run([bin_path, "channel", "create", "veyro", "--url", url, "--token", token, "--project", "project_veyro"], check=True, capture_output=True, text=True)
            subprocess.run([bin_path, "send", "veyro", "--as", "freebuff", "--owner-key", owner_key, "--url", url, "--token", token, "Compiler slice ready"], check=True, capture_output=True, text=True)
            subprocess.run([bin_path, "claim", "veyro", "--as", "freebuff", "--owner-key", owner_key, "--task", "t_comp", "--paths", "compiler/**", "--project", "project_veyro", "--url", url, "--token", token], check=True, capture_output=True, text=True)
            print("[PASS] Real owner-key channel send & task claim succeeded")
        finally:
            srv.terminate()
            srv.wait(timeout=3)

        # 3. Restart server from same WAL data-dir and verify persistence + graph + conflict resolution
        srv2 = start_server(bin_path, addr, data_dir, owner_key, token)
        try:
            wait_for_health(url)
            rr = subprocess.run([bin_path, "read", "veyro", "--url", url, "--token", token, "--json"], capture_output=True, text=True, check=True)
            assert "Compiler slice ready" in rr.stdout, f"missing persisted message: {rr.stdout}"

            # Overlapping claim MUST still fail after restart!
            ov = subprocess.run([bin_path, "claim", "veyro", "--as", "antigravity", "--owner-key", owner_key, "--task", "t_ov", "--paths", "compiler/parser.go", "--project", "project_veyro", "--url", url, "--token", token], capture_output=True, text=True)
            assert ov.returncode != 0 and "CONFLICT_DETECTED" in ov.stderr, f"expected conflict after restart: {ov.stderr}"
            print("[PASS] WAL replay preserved channel transcript & active path lock across restart")

            # Work Graph JSON
            gr = subprocess.run([bin_path, "graph", "--project", "project_veyro", "--url", url, "--token", token, "--json"], capture_output=True, text=True, check=True)
            graph = json.loads(gr.stdout)
            node_types = {n["node_type"] for n in graph["nodes"]}
            assert {"project", "task", "agent", "conflict"}.issubset(node_types), f"missing node types: {node_types}"
            print("[PASS] macaw graph projects project/agent/task/conflict nodes")

            # Resolve conflict
            cf = subprocess.run([bin_path, "conflicts", "--scope", "project_veyro", "--url", url, "--token", token], capture_output=True, text=True, check=True)
            assert "OPEN" in cf.stdout
            cid = [tok for tok in cf.stdout.split() if tok.startswith("conf_")][0]
            subprocess.run([bin_path, "resolve", cid, "--by", "owner.local/ayush", "--note", "Split compiler vs runtime", "--url", url, "--token", token], check=True, capture_output=True, text=True)
            cf2 = subprocess.run([bin_path, "conflicts", "--scope", "project_veyro", "--url", url, "--token", token], capture_output=True, text=True, check=True)
            assert "RESOLVED" in cf2.stdout
            print("[PASS] macaw resolve marks conflict RESOLVED")

            print("\nAll M5 hardened CLI & persistence tests passed!")
            return 0
        finally:
            srv2.terminate()
            srv2.wait(timeout=3)


if __name__ == "__main__":
    sys.exit(main())
