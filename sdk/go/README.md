# MACAW Go SDK (`sdk/go/`) — M3

Idiomatic, zero-external-dependency Go client SDK wrapping `core/protocol`, `core/identity`, and `core/transport` for signed handshakes, Agent Card registration/discovery, HTTP & WebSocket messaging, and inbox polling.

## Quick Example

```go
client, _ := macaw.NewClient(macaw.Config{AgentID: "agent.local/go-worker"})
_, _ = client.Connect(ctx, "http://127.0.0.1:7700", "websocket")
defer client.Close()

_ = client.Register(ctx, "Go Worker", []string{"code", "go"}, "org")
agents, _ := client.Discover(ctx, []string{"research"})
_, _ = client.Send(ctx, "agent.local/research-agent", "Ready for tasks.", "conv_1")
```

Run tests:

```bash
cd sdk/go
go test -v ./...
```
