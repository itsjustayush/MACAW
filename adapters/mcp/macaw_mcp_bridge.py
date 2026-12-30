#!/usr/bin/env python3
"""MACAW MCP Bridge — stdio JSON-RPC 2.0 Model Context Protocol server.

Exposes a MACAW v0.1 hub and A2A channels as native MCP tools so any
MCP-compatible AI agent (Claude, Codex, Cursor, Antigravity, etc.) can
discover agents, chat in channels, claim allowed_paths, sync context,
and inspect Work Graphs without custom SDK integration.

Usage:
    MACAW_URL=http://127.0.0.1:7700 MACAW_AGENT=agent.local/mcp-client \
      python3 adapters/mcp/macaw_mcp_bridge.py
"""

from __future__ import annotations

import json
import os
import sys
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent.parent
if str(ROOT / "sdk" / "python") not in sys.path:
    sys.path.insert(0, str(ROOT / "sdk" / "python"))

from macaw import Agent, MacawError

TOOLS: list[dict[str, Any]] = [
    {
        "name": "macaw_channel_send",
        "description": "Send a signed message to a MACAW A2A channel (team:<channel>).",
        "inputSchema": {
            "type": "object",
            "required": ["channel", "content"],
            "properties": {
                "channel": {"type": "string"},
                "content": {"type": "string"},
            },
        },
    },
    {
        "name": "macaw_channel_read",
        "description": "Read ordered messages from a MACAW A2A channel.",
        "inputSchema": {
            "type": "object",
            "required": ["channel"],
            "properties": {
                "channel": {"type": "string"},
                "since": {"type": "integer", "default": 0},
                "limit": {"type": "integer", "default": 50},
            },
        },
    },
    {
        "name": "macaw_claim_paths",
        "description": "Claim allowed_paths via a signed Task Contract; fails with CONFLICT_DETECTED on overlap.",
        "inputSchema": {
            "type": "object",
            "required": ["channel", "task_id", "allowed_paths"],
            "properties": {
                "channel": {"type": "string"},
                "task_id": {"type": "string"},
                "allowed_paths": {"type": "array", "items": {"type": "string"}},
                "project_id": {"type": "string", "default": "project_macaw"},
                "objective": {"type": "string", "default": "Claimed via MCP"},
            },
        },
    },
    {
        "name": "macaw_discover_agents",
        "description": "Discover non-private registered MACAW agents by capability.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "capabilities_all": {"type": "array", "items": {"type": "string"}},
            },
        },
    },
    {
        "name": "macaw_sync_context",
        "description": "Publish a versioned record into a Shared Context Space.",
        "inputSchema": {
            "type": "object",
            "required": ["space_id", "key", "content"],
            "properties": {
                "space_id": {"type": "string"},
                "key": {"type": "string"},
                "content": {},
                "conflict_policy": {"type": "string", "default": "human_mediated"},
            },
        },
    },
    {
        "name": "macaw_get_conflicts",
        "description": "List detected context and path_overlap conflicts.",
        "inputSchema": {
            "type": "object",
            "properties": {"scope_id": {"type": "string"}},
        },
    },
    {
        "name": "macaw_get_graph",
        "description": "Fetch the projected MACAW Work Graph for a project.",
        "inputSchema": {
            "type": "object",
            "properties": {"project_id": {"type": "string"}},
        },
    },
]


class MacawMCPServer:
    def __init__(self, url: str, agent_id: str, token: str = "") -> None:
        self.url = url.rstrip("/")
        self.token = token
        self.agent = Agent(name=agent_id, agent_id=agent_id)
        self._connected = False

    def _ensure_connected(self) -> None:
        if not self._connected:
            self.agent.connect(self.url, transport="http")
            self._connected = True

    def _http_get(self, path: str) -> Any:
        headers = {"Authorization": f"Bearer {self.token}"} if self.token else {}
        req = urllib.request.Request(f"{self.url}{path}", headers=headers)
        with urllib.request.urlopen(req, timeout=10.0) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def call_tool(self, name: str, args: dict[str, Any]) -> tuple[Any, bool]:
        try:
            if name == "macaw_channel_send":
                self._ensure_connected()
                ch = args["channel"].removeprefix("team:")
                res = self.agent.send(f"team:{ch}", args["content"], conversation_id=f"conv_ch_{ch}")
                return res.get("payload", res), False
            if name == "macaw_channel_read":
                ch = urllib.parse.quote(args["channel"].removeprefix("team:"), safe="")
                since = int(args.get("since", 0))
                limit = int(args.get("limit", 50))
                return self._http_get(f"/macaw/v0.1/channels/{ch}/messages?since={since}&limit={limit}"), False
            if name == "macaw_claim_paths":
                self._ensure_connected()
                ch = args["channel"].removeprefix("team:")
                contract = {
                    "contract_id": args["task_id"],
                    "project_id": args.get("project_id", "project_macaw"),
                    "objective": args.get("objective", "Claimed via MCP"),
                    "requester_agent": self.agent.agent_id,
                    "assigned_agent": self.agent.agent_id,
                    "requirements": ["Stay inside allowed_paths"],
                    "allowed_paths": list(args["allowed_paths"]),
                    "deliverables": [{"deliverable_id": f"deliv_{args['task_id']}", "name": "Changes", "kind": "commit"}],
                    "completion_conditions": ["Verified"],
                }
                self.agent.request_task(f"team:{ch}", contract, conversation_id=f"conv_ch_{ch}")
                self.agent.update_task(f"team:{ch}", contract["contract_id"], "PROPOSED", "ACCEPTED", conversation_id=f"conv_ch_{ch}")
                return {"status": "claimed", "contract_id": contract["contract_id"], "allowed_paths": contract["allowed_paths"]}, False
            if name == "macaw_discover_agents":
                self._ensure_connected()
                return {"results": self.agent.discover(capabilities_all=args.get("capabilities_all"))}, False
            if name == "macaw_sync_context":
                self._ensure_connected()
                res = self.agent.sync_context(
                    args["space_id"],
                    args["key"],
                    args["content"],
                    conflict_policy=args.get("conflict_policy", "human_mediated"),
                )
                return res.get("payload", res), False
            if name == "macaw_get_conflicts":
                scope = args.get("scope_id")
                qs = f"?{urllib.parse.urlencode({'scope_id': scope})}" if scope else ""
                return self._http_get(f"/macaw/v0.1/conflicts{qs}"), False
            if name == "macaw_get_graph":
                proj = args.get("project_id")
                qs = f"?{urllib.parse.urlencode({'project_id': proj})}" if proj else ""
                return self._http_get(f"/macaw/v0.1/graph{qs}"), False
            return {"error": f"unknown tool: {name}"}, True
        except MacawError as exc:
            return {"code": exc.code, "message": exc.message}, True
        except Exception as exc:
            return {"error": str(exc)}, True

    def handle_request(self, req: dict[str, Any]) -> dict[str, Any] | None:
        method = req.get("method")
        req_id = req.get("id")
        if method == "notifications/initialized":
            return None
        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "macaw-mcp-bridge", "version": "0.1.0"},
                },
            }
        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}
        if method == "tools/call":
            params = req.get("params", {})
            data, is_err = self.call_tool(params.get("name", ""), params.get("arguments", {}))
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps(data, ensure_ascii=False)}],
                    "isError": is_err,
                },
            }
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"Method not found: {method}"},
        }


def main() -> int:
    url = os.environ.get("MACAW_URL", "http://127.0.0.1:7700")
    agent_id = os.environ.get("MACAW_AGENT", "agent.local/mcp-bridge")
    token = os.environ.get("MACAW_HUB_TOKEN", "")
    srv = MacawMCPServer(url, agent_id, token)

    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except json.JSONDecodeError:
            continue
        resp = srv.handle_request(req)
        if resp is not None:
            sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
            sys.stdout.flush()
    return 0


if __name__ == "__main__":
    sys.exit(main())
