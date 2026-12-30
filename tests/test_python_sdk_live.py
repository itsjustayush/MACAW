#!/usr/bin/env python3
"""End-to-end cross-language test: Python SDK agents talking live through Go `macawd`."""

from __future__ import annotations

import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "sdk" / "python"))

from macaw import Agent, MacawError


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
    raise RuntimeError(f"macawd failed to become healthy at {url}")


def main() -> int:
    port = free_port()
    addr = f"127.0.0.1:{port}"
    url = f"http://{addr}"

    with tempfile.TemporaryDirectory() as tmp:
        bin_path = str(Path(tmp) / "macawd")
        subprocess.run(
            ["go", "build", "-o", bin_path, "./cmd/macawd"],
            cwd=str(ROOT / "core"),
            check=True,
        )
        proc = subprocess.Popen(
            [bin_path, "--addr", addr, "--trust-test-owner"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        dev = Agent("Developer Agent", agent_id="agent.local/developer")
        res = Agent("Research Agent", agent_id="agent.local/researcher")
        priv = Agent("Private Agent", agent_id="agent.local/private")
        try:
            wait_for_health(url)

            # 1. Signed handshakes (HTTP + WebSocket)
            dev.connect(url, transport="http")
            res.connect(url, transport="websocket")
            priv.connect(url, transport="http")
            print("[PASS] Python<->Go signed handshakes (HTTP + WebSocket)")

            # 2. Agent Card announce + discovery (private MUST be excluded)
            dev.register(capabilities=["coding", "go"])
            res.register(capabilities=["research", "analysis"])
            priv.register(capabilities=["research", "secret"], visibility="private")
            found = dev.discover(capabilities_all=["research"])
            assert [c["agent_id"] for c in found] == ["agent.local/researcher"], f"unexpected discover: {found}"
            print("[PASS] Agent discovery & private visibility filtering")

            # 3. Live HTTP -> WebSocket push delivery
            ack = dev.send(res.agent_id, "live cross-language ping", idempotency_key="idem_py_1")
            assert ack["payload"]["result"]["delivered_live"] is True
            pushed = res.receive_ws(timeout=5.0)
            assert pushed.content == "live cross-language ping"
            assert pushed.sender == dev.agent_id
            print("[PASS] Live HTTP -> Go macawd -> Python WebSocket delivery")

            # 4. Idempotent retry returns duplicate:true; tampered replay raises REPLAY_DETECTED
            dup_ack = dev.send(res.agent_id, "live cross-language ping", idempotency_key="idem_py_1")
            assert dup_ack["payload"]["result"].get("duplicate") is True
            try:
                dev.send(res.agent_id, "MUTATED", idempotency_key="idem_py_1")
                raise AssertionError("Expected REPLAY_DETECTED")
            except MacawError as exc:
                assert exc.code == "REPLAY_DETECTED", f"got {exc.code}"
            print("[PASS] Idempotency retry & REPLAY_DETECTED guard")

            # 5. Task contract request -> accept -> complete + offline inbox drain
            contract = {
                "contract_id": "task_e2e_01",
                "project_id": "project_veyro",
                "objective": "Verify M3 cross-language task flow",
                "requester_agent": dev.agent_id,
                "assigned_agent": res.agent_id,
                "requirements": ["Execute task lifecycle"],
                "deliverables": [{"deliverable_id": "d1", "name": "Summary", "kind": "report"}],
                "completion_conditions": ["Completed event arrives"],
            }
            dev.request_task(res.agent_id, contract, conversation_id="conv_e2e")
            task_msg = res.receive_ws(timeout=5.0)
            assert task_msg.type == "task.request"
            res.update_task(dev.agent_id, "task_e2e_01", "PROPOSED", "ACCEPTED", conversation_id="conv_e2e")
            res.complete_task(
                dev.agent_id,
                "task_e2e_01",
                "All checks passed.",
                contract["deliverables"],
                conversation_id="conv_e2e",
            )
            inbox = dev.poll_inbox()
            assert [m.type for m in inbox] == ["task.update", "task.complete"]
            print("[PASS] Task Contract lifecycle & offline inbox drain")

            # 6. Illegal transition rejected
            try:
                dev.update_task(res.agent_id, "task_e2e_01", "INTEGRATED", "IN_PROGRESS")
                raise AssertionError("Expected INVALID_TRANSITION")
            except MacawError as exc:
                assert exc.code == "INVALID_TRANSITION", f"got {exc.code}"
            print("[PASS] Illegal task transition rejected (INVALID_TRANSITION)")

            # 7. M4: Shared Context Space sync + snapshot + delta + divergence conflict
            sync1 = dev.sync_context("ctx_live", "arch/db", {"engine": "sqlite-wal"}, record_id="rec_live_1")
            assert sync1["payload"]["result"]["cursor"] == "cur_000001"
            sync2 = res.sync_context("ctx_live", "arch/db", {"engine": "badger"}, version=2, record_id="rec_live_2")
            assert sync2["payload"]["result"]["conflicts"], "expected context_divergence conflict"
            snap = dev.get_context("ctx_live", mode="snapshot")
            assert snap["records"][0]["content"] == {"engine": "sqlite-wal"}
            delta = dev.get_context("ctx_live", mode="delta", since_cursor="cur_000001")
            assert len(delta["records"]) == 1 and delta["records"][0]["record_id"] == "rec_live_2"
            print("[PASS] M4 Shared Context sync, snapshot, delta, and divergence detection")

            # 8. M4: Cross-agent allowed_paths overlap detection
            overlap_contract = {
                "contract_id": "task_overlap_live",
                "project_id": "project_macaw",
                "objective": "Claim core/identity/**",
                "requester_agent": dev.agent_id,
                "assigned_agent": dev.agent_id,
                "requirements": ["Claim path"],
                "allowed_paths": ["core/identity/**"],
                "deliverables": [{"deliverable_id": "d2", "name": "Patch", "kind": "commit"}],
                "completion_conditions": ["Merged"],
            }
            dev.request_task(dev.agent_id, overlap_contract)
            dev.update_task(dev.agent_id, "task_overlap_live", "PROPOSED", "ACCEPTED")
            try:
                res.request_task(
                    res.agent_id,
                    {
                        **overlap_contract,
                        "contract_id": "task_overlap_bad",
                        "requester_agent": res.agent_id,
                        "assigned_agent": res.agent_id,
                        "allowed_paths": ["core/**"],
                    },
                )
                raise AssertionError("Expected CONFLICT_DETECTED for overlapping allowed_paths")
            except MacawError as exc:
                assert exc.code == "CONFLICT_DETECTED", f"got {exc.code}"
            conflicts = dev.get_conflicts()
            assert any(c["kind"] == "path_overlap" for c in conflicts)
            print("[PASS] M4 Cross-agent allowed_paths overlap rejected (CONFLICT_DETECTED)")

            print("\nAll cross-language Python SDK <-> Go macawd tests passed!")
            return 0
        finally:
            res.close()
            dev.close()
            priv.close()
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()


if __name__ == "__main__":
    sys.exit(main())
