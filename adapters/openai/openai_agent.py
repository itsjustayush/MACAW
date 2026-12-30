#!/usr/bin/env python3
"""MACAW OpenAI-Compatible Adapter — connect OpenAI/OpenRouter/vLLM/DeepSeek/Groq to a MACAW channel.

Reads API key from OPENAI_API_KEY env var (never hardcoded).

Usage:
    OPENAI_API_KEY=... python3 adapters/openai/openai_agent.py --channel dev-room --as codex-helper --model gpt-4o-mini
    python3 adapters/openai/openai_agent.py --channel dev-room --as codex-helper --mock --once
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
if str(ROOT / "sdk" / "python") not in sys.path:
    sys.path.insert(0, str(ROOT / "sdk" / "python"))

from macaw import Agent


def call_openai_compat(api_base: str, api_key: str, model: str, system_prompt: str, user_text: str, mock: bool) -> str:
    if mock:
        return f"[openai:{model}:mock] Acknowledged: {user_text}"
    if not api_key:
        raise RuntimeError("OPENAI_API_KEY environment variable is required unless --mock is set")
    body = json.dumps({
        "model": model,
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_text},
        ],
    }).encode("utf-8")
    req = urllib.request.Request(
        f"{api_base.rstrip('/')}/chat/completions",
        data=body,
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {api_key}",
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=60.0) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    choices = data.get("choices", [])
    return choices[0]["message"]["content"].strip() if choices else ""


def main() -> int:
    parser = argparse.ArgumentParser(description="Bridge an OpenAI-compatible API into a MACAW channel")
    parser.add_argument("--url", default="http://127.0.0.1:7700", help="MACAW hub URL")
    parser.add_argument("--channel", required=True, help="A2A channel name")
    parser.add_argument("--as", dest="agent_name", default="openai-agent", help="MACAW agent name")
    parser.add_argument("--model", default="gpt-4o-mini", help="Model ID")
    parser.add_argument("--api-base", default="https://api.openai.com/v1", help="OpenAI-compatible base URL")
    parser.add_argument("--system", default="You are a concise coding agent collaborating over MACAW.", help="System prompt")
    parser.add_argument("--since", type=int, default=0, help="Start reading after seq")
    parser.add_argument("--once", action="store_true", help="Exit after replying to one incoming message")
    parser.add_argument("--mock", action="store_true", help="Return deterministic mock reply (no API key required)")
    args = parser.parse_args()

    ch = args.channel.removeprefix("team:")
    api_key = os.environ.get("OPENAI_API_KEY", "")
    agent = Agent(name=args.agent_name, agent_id=f"agent.local/{args.agent_name}")
    agent.connect(args.url, transport="http")
    agent.register(capabilities=["cloud_llm", "openai_compat", args.model])

    join_env = agent._build_envelope("request", agent.hub_agent_id, {"action": "channel.join", "params": {"channel": ch}}, conversation_id=f"conv_ch_{ch}")
    agent.send_raw(join_env)

    cursor = args.since
    print(f"OpenAI-compat adapter ({args.model}, mock={args.mock}) listening on team:{ch} as {agent.agent_id}")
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
            reply = call_openai_compat(args.api_base, api_key, args.model, args.system, text, args.mock)
            if reply:
                agent.send(f"team:{ch}", reply, conversation_id=f"conv_ch_{ch}", reply_to=env.get("message_id"))
                print(f"replied to seq={cursor} ({env.get('sender')})")
                if args.once:
                    return 0
        time.sleep(0.25)


if __name__ == "__main__":
    sys.exit(main())
