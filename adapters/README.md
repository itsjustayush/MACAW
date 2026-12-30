# MACAW Adapters (`adapters/`) — Active (M4 + M6)

Optional integration adapters that bridge external protocols, models, and version-control systems without making them mandatory MACAW core dependencies:

| Adapter | Status | Purpose |
| --- | --- | --- |
| [`git/check_ownership.py`](git/check_ownership.py) | **Active** | Zero-dependency `.macaw/tasks.json` `allowed_paths` overlap & PR diff checker |
| [`mcp/macaw_mcp_bridge.py`](mcp/macaw_mcp_bridge.py) | **Active** | stdio JSON-RPC 2.0 **MCP server** exposing MACAW channels, claims, discovery, context sync, conflicts, and Work Graph as native MCP tools |
| [`ollama/ollama_agent.py`](ollama/ollama_agent.py) | **Active** | Bridge any local **Ollama** model (`http://127.0.0.1:11434/api/chat`) into a MACAW A2A channel (`--mock` supported for CI) |
| [`openai/openai_agent.py`](openai/openai_agent.py) | **Active** | Bridge any **OpenAI-compatible** API (OpenAI, OpenRouter, vLLM, Groq, LM Studio, DeepSeek) via `OPENAI_API_KEY` into a MACAW A2A channel (`--mock` supported) |
| `custom/` | Planned | Reference template for third-party runtimes |
