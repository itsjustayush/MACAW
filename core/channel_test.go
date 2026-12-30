package core_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/itsjustayush/MACAW/core/channels"
	"github.com/itsjustayush/MACAW/core/identity"
	"github.com/itsjustayush/MACAW/core/protocol"
	"github.com/itsjustayush/MACAW/core/transport"
)

func TestA2AChannelsCreateJoinBroadcastAndTranscript(t *testing.T) {
	ts, _, _, devKP, resKP, devCert, resCert := setupTestServer(t)
	addr := strings.TrimPrefix(ts.URL, "http://")

	// 1. Create channel via REST
	body, _ := json.Marshal(map[string]string{
		"id":         "dev-room",
		"topic":      "Coordinate Freebuff and Antigravity",
		"project_id": "project_macaw",
	})
	resp, err := http.Post(ts.URL+"/macaw/v0.1/channels", "application/json", bytes.NewReader(body))
	if err != nil || resp.StatusCode != http.StatusCreated {
		t.Fatalf("create channel failed: %v %v", err, resp)
	}
	resp.Body.Close()

	// 2. Developer joins over HTTP
	if r, _ := postEnvelope(t, ts.URL, makeHello(t, "agent.local/developer", "inst_dev001", devKP, devCert)); r.StatusCode != http.StatusOK {
		t.Fatal("dev handshake failed")
	}
	joinDev := protocol.Envelope{
		Protocol:       "macaw",
		Version:        "0.1",
		MessageID:      "msg_j_dev",
		IdempotencyKey: "msg_j_dev",
		Type:           "request",
		Sender:         "agent.local/developer",
		SenderInstance: "inst_dev001",
		Recipient:      "agent.local/hub",
		ConversationID: "conv_join",
		Timestamp:      "2026-12-30T08:00:00Z",
		Payload:        json.RawMessage(`{"action":"channel.join","params":{"channel":"dev-room"}}`),
	}
	_ = identity.SignEnvelope(&joinDev, devKP)
	if r, o := postEnvelope(t, ts.URL, joinDev); r.StatusCode != http.StatusOK || !strings.Contains(string(o.Payload), `"channel.join"`) {
		t.Fatalf("dev join failed: %d %s", r.StatusCode, string(o.Payload))
	}

	// 3. Researcher connects over WebSocket and joins channel
	ws, err := transport.DialWebSocket(addr, "/macaw/v0.1/ws")
	if err != nil {
		t.Fatal(err)
	}
	defer ws.Close()
	hb, _ := json.Marshal(makeHello(t, "agent.local/researcher", "inst_res001", resKP, resCert))
	if err := ws.WriteClientText(hb); err != nil {
		t.Fatal(err)
	}
	if _, err := ws.ReadText(1 << 20); err != nil {
		t.Fatal(err)
	}
	joinRes := protocol.Envelope{
		Protocol:       "macaw",
		Version:        "0.1",
		MessageID:      "msg_j_res",
		IdempotencyKey: "msg_j_res",
		Type:           "request",
		Sender:         "agent.local/researcher",
		SenderInstance: "inst_res001",
		Recipient:      "agent.local/hub",
		ConversationID: "conv_join",
		Timestamp:      "2026-12-30T08:00:01Z",
		Payload:        json.RawMessage(`{"action":"channel.join","params":{"channel":"dev-room"}}`),
	}
	_ = identity.SignEnvelope(&joinRes, resKP)
	if r, _ := postEnvelope(t, ts.URL, joinRes); r.StatusCode != http.StatusOK {
		t.Fatalf("res join failed: %d", r.StatusCode)
	}

	// 4. Developer sends to team:dev-room -> Researcher receives live over WS
	chMsg := protocol.Envelope{
		Protocol:       "macaw",
		Version:        "0.1",
		MessageID:      "msg_room_1",
		IdempotencyKey: "msg_room_1",
		Type:           "message",
		Sender:         "agent.local/developer",
		SenderInstance: "inst_dev001",
		Recipient:      "team:dev-room",
		ConversationID: "conv_ch_dev-room",
		Timestamp:      "2026-12-30T08:00:02Z",
		Payload:        json.RawMessage(`{"content":"Hey team, claiming core/"}`),
	}
	_ = identity.SignEnvelope(&chMsg, devKP)
	r, ack := postEnvelope(t, ts.URL, chMsg)
	if r.StatusCode != http.StatusOK || !strings.Contains(string(ack.Payload), `"delivered_live":true`) {
		t.Fatalf("expected live fan-out, got %d %s", r.StatusCode, string(ack.Payload))
	}
	pushed, err := ws.ReadText(1 << 20)
	if err != nil || !strings.Contains(string(pushed), "claiming core/") {
		t.Fatalf("expected channel broadcast on WS, got %q (%v)", string(pushed), err)
	}

	// 5. Verify ordered transcript endpoint
	tResp, err := http.Get(ts.URL + "/macaw/v0.1/channels/dev-room/messages?since=0")
	if err != nil {
		t.Fatal(err)
	}
	defer tResp.Body.Close()
	var transcript struct {
		Messages []channels.ChannelMessage `json:"messages"`
	}
	_ = json.NewDecoder(tResp.Body).Decode(&transcript)
	if len(transcript.Messages) != 1 || transcript.Messages[0].Seq != 1 {
		t.Fatalf("unexpected transcript: %+v", transcript.Messages)
	}
}
