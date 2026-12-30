#!/usr/bin/env python3
"""Live two-agent MACAW v0.1 demo using the Python SDK + Go `macawd` server.

Start the server first:
    cd core && go run ./cmd/macawd --addr 127.0.0.1:7700 --trust-test-owner

Then run this demo:
    PYTHONPATH=sdk/python python3 examples/two_agent_demo.py
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT / "sdk" / "python") not in sys.path:
    sys.path.insert(0, str(ROOT / "sdk" / "python"))

from macaw import Agent, MacawError


def main() -> int:
    parser = argparse.ArgumentParser(description="Run a live two-agent MACAW v0.1 demo")
    parser.add_argument("--url", default="http://127.0.0.1:7700", help="macawd base URL")
    args = parser.parse_args()

    dev = Agent(name="Developer Agent", agent_id="agent.local/developer")
    res = Agent(name="Research Agent", agent_id="agent.local/researcher")
    shadow = Agent(name="Private Ops", agent_id="agent.local/private-ops")

    try:
        print(f"Connecting to {args.url} ...")
        dev.connect(args.url, transport="http")
        res.connect(args.url, transport="websocket")
        shadow.connect(args.url, transport="http")
        print("  [OK] Signed handshakes accepted (mutual Ed25519 nonce proof verified)")

        dev.register(capabilities=["coding", "architecture"])
        res.register(capabilities=["research", "document_analysis"])
        shadow.register(capabilities=["research", "internal_audit"], visibility="private")

        found = dev.discover(capabilities_all=["research"])
        found_ids = [c["agent_id"] for c in found]
        print(f"  [OK] Developer discovered research agents: {found_ids}")

        # Real-time HTTP -> WebSocket message delivery
        ack = dev.send(
            to=res.agent_id,
            content="Please compare SQLite WAL vs BadgerDB for standalone MACAW.",
            conversation_id="conv_demo_01",
            project_id="project_veyro",
        )
        incoming = res.receive_ws(timeout=5.0)
        print(f"  [OK] Researcher received live WS message (delivered_live={ack['payload']['result']['delivered_live']}): {incoming.content!r}")

        # Structured Task Contract lifecycle: PROPOSED -> ACCEPTED -> COMPLETED
        contract = {
            "contract_id": "task_demo_storage_01",
            "project_id": "project_veyro",
            "objective": "Compare embedded storage engines for standalone MACAW.",
            "requester_agent": dev.agent_id,
            "assigned_agent": res.agent_id,
            "requirements": ["Compare SQLite WAL vs BadgerDB"],
            "deliverables": [
                {
                    "deliverable_id": "deliv_report",
                    "name": "Storage Comparison",
                    "kind": "document",
                    "path": "docs/storage.md",
                }
            ],
            "completion_conditions": ["Covers durability and binary size"],
        }
        dev.request_task(res.agent_id, contract, conversation_id="conv_demo_01")
        _ = res.receive_ws(timeout=5.0)
        res.update_task(
            dev.agent_id,
            contract["contract_id"],
            "PROPOSED",
            "ACCEPTED",
            summary="Accepted task contract.",
            conversation_id="conv_demo_01",
        )
        res.complete_task(
            dev.agent_id,
            contract["contract_id"],
            "Recommend SQLite WAL for standalone and PostgreSQL for federated hubs.",
            contract["deliverables"],
            conversation_id="conv_demo_01",
        )
        dev_inbox = dev.poll_inbox()
        print(f"  [OK] Developer drained {len(dev_inbox)} task event(s) from offline inbox: {[m.type for m in dev_inbox]}")

        # Demonstrate protocol guard: illegal transition INTEGRATED -> IN_PROGRESS
        try:
            dev.update_task(res.agent_id, contract["contract_id"], "INTEGRATED", "IN_PROGRESS")
            print("  [UNEXPECTED] illegal transition succeeded!")
            return 1
        except MacawError as exc:
            print(f"  [OK] Server rejected illegal transition: {exc.code} ({exc.message})")

        print("\nDemo completed cleanly!")
        return 0
    finally:
        res.close()
        dev.close()
        shadow.close()


if __name__ == "__main__":
    sys.exit(main())
