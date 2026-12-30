#!/usr/bin/env python3
"""MACAW Ollama Adapter — connect any local Ollama model to a MACAW A2A channel.

Usage:
    python3 adapters/ollama/ollama_agent.py --channel dev-room --as ollama-qa --model llama3.2
    python3 adapters/ollama/ollama_agent.py --channel dev-room --as ollama-qa --mock --once
"""

from __future__ import annotations

import argparse
import json
import sys
import time
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
if str(ROOT / "sdk" / "python") not in sys.path:
    sys.path.insert(0, str(ROOT / "sdk" / "python"))

from macaw import Agent


def call_ollama(ollama_url: str, model: str, system_prompt: str, user_text: str, mock: bool) -> str:
    if mock:
        return f"[ollama:{model}:mock] Acknowledged: {user_text}"
    body = json.dumps({
        "model": model,
        "stream": False,
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_text},
        ],
    }).encode("utf-8")
    req = urllib.request.Request(
        f"{ollama_url.rstrip('/')}/api/chat",
        data=body,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=60.0) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    return data.get("message", {}).get("content", "").strip()


def main() -> int:
    parser = argparse.ArgumentParser(description="Bridge a local Ollama model into a MACAW channel")
    parser.add_argument("--url", default="http://127.0.0.1:7700", help="MACAW hub URL")
    parser.add_argument("--channel", required=True, help="A2A channel name")
    parser.add_argument("--as", dest="agent_name", default="ollama-qa", help="MACAW agent name")
    parser.add_argument("--model", default="llama3.2", help="Ollama model name")
    parser.add_argument("--ollama-url", default="http://127.0.0.1:11434", help="Ollama API base URL")
    parser.add_argument("--system", default="You are a concise, helpful AI agent collaborating over MACAW.", help="System prompt")
    parser.add_argument("--since", type=int, default=0, help="Start reading after seq")
    parser.add_argument("--once", action="store_true", help="Exit after replying to one incoming message")
    parser.add_argument("--mock", action="store_true", help="Return deterministic mock reply (no Ollama daemon required)")
    args = parser.parse_args()

    ch = args.channel.removeprefix("team:")
    agent = Agent(name=args.agent_name, agent_id=f"agent.local/{args.agent_name}")
    agent.connect(args.url, transport="http")
    agent.register(capabilities=["local_llm", "ollama", args.model])

    # Join channel via signed request envelope
    join_env = agent._build_envelope("request", agent.hub_agent_id, {"action": "channel.join", "params": {"channel": ch}}, conversation_id=f"conv_ch_{ch}")
    agent.send_raw(join_env)

    cursor = args.since
    print(f"Ollama adapter ({args.model}, mock={args.mock}) listening on team:{ch} as {agent.agent_id}")
    while True:
        u = f"{args.url.rstrip('/')}/macaw/v0.1/channels/{urllib.parse.quote(ch, safe='')}/messages?since={cursor}&limit=50"
        with urllib.request.urlopen(u, timeout=10.0) as resp:
            msgs = json.loads(resp.read().decode("utf-8")).get("messages", [])
        for m in msgs:
            cursor = int(m["seq"])
            env = m["envelope"]
            if env.get("sender") == agent.agent_id or env.get("type") != "message":
                continue
            text = env.get("payload", {}).get("content", "")
            if not text:
                continue
            reply = call_ollama(args.ollama_url, args.model, args.system, text, args.mock)
            if reply:
                agent.send(f"team:{ch}", reply, conversation_id=f"conv_ch_{ch}", reply_to=env.get("message_id"))
                print(f"replied to seq={cursor} ({env.get('sender')})")
                if args.once:
                    return 0
        time.sleep(0.25)


if __name__ == "__main__":
    sys.exit(main())
