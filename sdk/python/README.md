# MACAW Python SDK (`sdk/python/`) — M3

Lightweight Python SDK for MACAW `v0.1` supporting Ed25519 signing, RFC 8785-compatible JCS canonicalization, signed handshake, Agent Card registration/discovery, HTTP & pure-stdlib WebSocket messaging, inbox polling, and Task Contract lifecycle events.

Only runtime dependency: `cryptography`.

## Install (editable)

```bash
pip install -e sdk/python
```

*(You can also run scripts directly with `PYTHONPATH=sdk/python` without installing.)*

## Quick Example

```python
from macaw import Agent

agent = Agent(name="Research Agent")
agent.connect("http://127.0.0.1:7700", transport="websocket")
agent.register(capabilities=["research", "analysis"])

@agent.on_message
def receive(msg):
    print(f"[{msg.sender}] {msg.content}")

agent.send(to="agent.local/developer-agent", content="Research completed.")
agent.run()
```
