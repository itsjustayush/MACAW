package core_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/itsjustayush/MACAW/core/identity"
	"github.com/itsjustayush/MACAW/core/protocol"
	"github.com/itsjustayush/MACAW/core/transport"
)

func setupTestServer(t *testing.T) (*httptest.Server, *transport.Server, *identity.KeyPair, *identity.KeyPair, *identity.KeyPair, *protocol.DelegationCert, *protocol.DelegationCert) {
	t.Helper()
	now := time.Date(2026, 12, 30, 8, 0, 0, 0, time.UTC)
	ownerKP, _ := identity.GenerateKeyPair()
	hubKP, _ := identity.GenerateKeyPair()
	devKP, _ := identity.GenerateKeyPair()
	resKP, _ := identity.GenerateKeyPair()

	makeCert := func(id, agent, inst string, kp *identity.KeyPair) *protocol.DelegationCert {
		c := &protocol.DelegationCert{
			CertType:          "macaw.delegation",
			Version:           protocol.ProtocolVersion,
			CertID:            id,
			OwnerID:           "owner.local/alice",
			OwnerKeyID:        ownerKP.KeyID,
			AgentID:           agent,
			InstanceID:        inst,
			InstancePublicKey: kp.PubB64URL,
			InstanceKeyID:     kp.KeyID,
			IssuedAt:          now.Add(-time.Hour).Format(time.RFC3339),
			ExpiresAt:         now.Add(24 * time.Hour).Format(time.RFC3339),
			AllowedScopes:     []string{"*"},
		}
		canon, _ := identity.CanonicalizeWithoutSignature(c)
		c.Signature = identity.SignBytes(protocol.DomainDelegation, canon, ownerKP)
		return c
	}

	hubCert := makeCert("cert_hub", "agent.local/hub", "inst_hub001", hubKP)
	devCert := makeCert("cert_dev", "agent.local/developer", "inst_dev001", devKP)
	resCert := makeCert("cert_res", "agent.local/researcher", "inst_res001", resKP)

	macawSrv := transport.NewServer(transport.Config{
		AgentID:        "agent.local/hub",
		InstanceID:     "inst_hub001",
		OwnerID:        "owner.local/alice",
		OwnerKey:       ownerKP,
		InstanceKey:    hubKP,
		DelegationCert: hubCert,
		RequireAuth:    true,
		NowFn:          func() time.Time { return now },
	})
	ts := httptest.NewServer(macawSrv.Handler())
	t.Cleanup(ts.Close)
	return ts, macawSrv, ownerKP, devKP, resKP, devCert, resCert
}

func makeHello(t *testing.T, agent, inst string, kp *identity.KeyPair, cert *protocol.DelegationCert) protocol.Envelope {
	t.Helper()
	nonce, _ := identity.RandomNonceB64URL()
	pb, _ := json.Marshal(protocol.HandshakePayload{
		Phase:             "hello",
		SupportedVersions: []string{"0.1"},
		Encodings:         []string{"json"},
		Transports:        []string{"http", "websocket"},
		Nonce:             nonce,
		DelegationCert:    cert,
	})
	env := protocol.Envelope{
		Protocol:       protocol.ProtocolName,
		Version:        protocol.ProtocolVersion,
		MessageID:      "msg_hello_" + inst,
		IdempotencyKey: "idem_hello_" + inst,
		Type:           "handshake.hello",
		Sender:         agent,
		SenderInstance: inst,
		Recipient:      "agent.local/hub",
		ConversationID: "conv_hs_" + inst,
		Timestamp:      "2026-12-30T08:00:00Z",
		Payload:        pb,
	}
	if err := identity.SignEnvelope(&env, kp); err != nil {
		t.Fatal(err)
	}
	return env
}

func postEnvelope(t *testing.T, baseURL string, env protocol.Envelope) (*http.Response, protocol.Envelope) {
	t.Helper()
	b, _ := json.Marshal(env)
	resp, err := http.Post(baseURL+"/macaw/v0.1/messages", "application/json", bytes.NewReader(b))
	if err != nil {
		t.Fatalf("POST /messages failed: %v", err)
	}
	defer resp.Body.Close()
	var out protocol.Envelope
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatalf("decode response envelope: %v", err)
	}
	return resp, out
}

func TestHTTPHandshakeDiscoveryDedupAndReplay(t *testing.T) {
	ts, srv, ownerKP, devKP, _, devCert, _ := setupTestServer(t)

	// 1. Handshake over HTTP
	hello := makeHello(t, "agent.local/developer", "inst_dev001", devKP, devCert)
	resp, out := postEnvelope(t, ts.URL, hello)
	if resp.StatusCode != http.StatusOK || out.Type != "handshake.accept" {
		t.Fatalf("expected 200 handshake.accept, got %d %s (%s)", resp.StatusCode, out.Type, string(out.Payload))
	}

	// 2. Announce public Agent Card + private Agent Card
	announceCard := func(id, visibility, msgID string, caps []string) {
		card := protocol.AgentCard{
			CardType:         "macaw.agent-card",
			Version:          "0.1",
			AgentID:          id,
			OwnerID:          "owner.local/alice",
			DisplayName:      id,
			Capabilities:     caps,
			ProtocolVersions: []string{"0.1"},
			Transports:       []string{"http"},
			Status:           "available",
			Visibility:       visibility,
			TTLSeconds:       60,
			UpdatedAt:        "2026-12-30T08:00:00Z",
		}
		canon, _ := identity.CanonicalizeWithoutSignature(card)
		card.Signature = identity.SignBytes(protocol.DomainAgentCard, canon, ownerKP)
		pb, _ := json.Marshal(protocol.AgentDiscoverPayload{Op: "announce", AgentCard: &card})
		env := protocol.Envelope{
			Protocol:       "macaw",
			Version:        "0.1",
			MessageID:      msgID,
			IdempotencyKey: msgID,
			Type:           "agent.discover",
			Sender:         "agent.local/developer",
			SenderInstance: "inst_dev001",
			Recipient:      "agent.local/hub",
			ConversationID: "conv_disc",
			Timestamp:      "2026-12-30T08:00:01Z",
			Payload:        pb,
		}
		_ = identity.SignEnvelope(&env, devKP)
		r, o := postEnvelope(t, ts.URL, env)
		if r.StatusCode != http.StatusOK || o.Type != "response" {
			t.Fatalf("announce %s failed: %d %s", id, r.StatusCode, string(o.Payload))
		}
	}
	announceCard("agent.local/public-res", "org", "msg_ann_1", []string{"research", "analysis"})
	announceCard("agent.local/secret-ops", "private", "msg_ann_2", []string{"research", "secret"})

	// Query via HTTP GET: private agent MUST NOT be returned
	r, err := http.Get(ts.URL + "/macaw/v0.1/agents?capability=research&version=0.1")
	if err != nil {
		t.Fatal(err)
	}
	defer r.Body.Close()
	var listResp struct {
		Results []protocol.AgentCard `json:"results"`
	}
	_ = json.NewDecoder(r.Body).Decode(&listResp)
	if len(listResp.Results) != 1 || listResp.Results[0].AgentID != "agent.local/public-res" {
		t.Fatalf("expected only public-res, got %+v", listResp.Results)
	}

	// 3. Idempotent retry returns duplicate:true; mutated payload with same idempotency_key -> REPLAY_DETECTED
	msgEnv := protocol.Envelope{
		Protocol:       "macaw",
		Version:        "0.1",
		MessageID:      "msg_m1",
		IdempotencyKey: "idem_shared_1",
		Type:           "message",
		Sender:         "agent.local/developer",
		SenderInstance: "inst_dev001",
		Recipient:      "agent.local/researcher",
		ConversationID: "conv_1",
		Timestamp:      "2026-12-30T08:00:02Z",
		Payload:        json.RawMessage(`{"content":"hello researcher"}`),
	}
	_ = identity.SignEnvelope(&msgEnv, devKP)
	r1, _ := postEnvelope(t, ts.URL, msgEnv)
	if r1.StatusCode != http.StatusOK {
		t.Fatalf("first message failed: %d", r1.StatusCode)
	}
	r2, o2 := postEnvelope(t, ts.URL, msgEnv)
	if r2.StatusCode != http.StatusOK || !strings.Contains(string(o2.Payload), `"duplicate":true`) {
		t.Fatalf("expected duplicate ack, got %d %s", r2.StatusCode, string(o2.Payload))
	}

	tamperedReplay := msgEnv
	tamperedReplay.MessageID = "msg_m2"
	tamperedReplay.Payload = json.RawMessage(`{"content":"MUTATED payload"}`)
	_ = identity.SignEnvelope(&tamperedReplay, devKP)
	r3, o3 := postEnvelope(t, ts.URL, tamperedReplay)
	if r3.StatusCode != http.StatusConflict || !strings.Contains(string(o3.Payload), protocol.ErrReplayDetected) {
		t.Fatalf("expected 409 REPLAY_DETECTED, got %d %s", r3.StatusCode, string(o3.Payload))
	}

	// 4. Illegal task transition rejected with INVALID_TRANSITION
	badTask := protocol.Envelope{
		Protocol:       "macaw",
		Version:        "0.1",
		MessageID:      "msg_bad_task",
		IdempotencyKey: "idem_bad_task",
		Type:           "task.update",
		Sender:         "agent.local/developer",
		SenderInstance: "inst_dev001",
		Recipient:      "agent.local/researcher",
		ConversationID: "conv_1",
		Timestamp:      "2026-12-30T08:00:03Z",
		Payload:        json.RawMessage(`{"contract_id":"t1","from_state":"INTEGRATED","to_state":"IN_PROGRESS"}`),
	}
	_ = identity.SignEnvelope(&badTask, devKP)
	r4, o4 := postEnvelope(t, ts.URL, badTask)
	if r4.StatusCode != http.StatusConflict || !strings.Contains(string(o4.Payload), protocol.ErrInvalidTransition) {
		t.Fatalf("expected 409 INVALID_TRANSITION, got %d %s", r4.StatusCode, string(o4.Payload))
	}

	// 5. Offline message sits in researcher inbox until drained
	inboxResp, err := http.Get(ts.URL + "/macaw/v0.1/inbox?agent_id=agent.local/researcher")
	if err != nil {
		t.Fatal(err)
	}
	defer inboxResp.Body.Close()
	var inbox struct {
		Messages []protocol.Envelope `json:"messages"`
	}
	_ = json.NewDecoder(inboxResp.Body).Decode(&inbox)
	if len(inbox.Messages) != 1 || inbox.Messages[0].MessageID != "msg_m1" {
		t.Fatalf("expected queued msg_m1, got %+v", inbox.Messages)
	}
	_ = srv
}

func TestWebSocketHandshakeAndLiveDelivery(t *testing.T) {
	ts, _, _, devKP, resKP, devCert, resCert := setupTestServer(t)
	addr := strings.TrimPrefix(ts.URL, "http://")

	// 1. Developer completes HTTP handshake first
	devHello := makeHello(t, "agent.local/developer", "inst_dev001", devKP, devCert)
	if r, _ := postEnvelope(t, ts.URL, devHello); r.StatusCode != http.StatusOK {
		t.Fatalf("dev handshake failed: %d", r.StatusCode)
	}

	// 2. Researcher connects over WebSocket
	ws, err := transport.DialWebSocket(addr, "/macaw/v0.1/ws")
	if err != nil {
		t.Fatalf("ws dial failed: %v", err)
	}
	defer ws.Close()

	// Sending application message before handshake MUST return POLICY_DENIED
	premature := protocol.Envelope{
		Protocol:       "macaw",
		Version:        "0.1",
		MessageID:      "msg_premature",
		IdempotencyKey: "idem_premature",
		Type:           "message",
		Sender:         "agent.local/researcher",
		SenderInstance: "inst_res001",
		Recipient:      "agent.local/developer",
		ConversationID: "conv_ws",
		Timestamp:      "2026-12-30T08:00:00Z",
		Payload:        json.RawMessage(`{"content":"too early"}`),
	}
	_ = identity.SignEnvelope(&premature, resKP)
	pb, _ := json.Marshal(premature)
	if err := ws.WriteClientText(pb); err != nil {
		t.Fatal(err)
	}
	errFrame, err := ws.ReadText(1 << 20)
	if err != nil || !strings.Contains(string(errFrame), protocol.ErrPolicyDenied) {
		t.Fatalf("expected POLICY_DENIED before handshake, got %q (%v)", string(errFrame), err)
	}

	// 3. Researcher performs handshake over WebSocket
	resHello := makeHello(t, "agent.local/researcher", "inst_res001", resKP, resCert)
	hb, _ := json.Marshal(resHello)
	if err := ws.WriteClientText(hb); err != nil {
		t.Fatal(err)
	}
	acceptFrame, err := ws.ReadText(1 << 20)
	if err != nil || !strings.Contains(string(acceptFrame), `"handshake.accept"`) {
		t.Fatalf("expected handshake.accept over WS, got %q (%v)", string(acceptFrame), err)
	}

	// 4. Developer sends message over HTTP -> Researcher receives live over WebSocket!
	liveMsg := protocol.Envelope{
		Protocol:       "macaw",
		Version:        "0.1",
		MessageID:      "msg_live_1",
		IdempotencyKey: "idem_live_1",
		Type:           "message",
		Sender:         "agent.local/developer",
		SenderInstance: "inst_dev001",
		Recipient:      "agent.local/researcher",
		ConversationID: "conv_ws",
		Timestamp:      "2026-12-30T08:00:05Z",
		Payload:        json.RawMessage(`{"content":"live HTTP to WS delivery"}`),
	}
	_ = identity.SignEnvelope(&liveMsg, devKP)
	r, ack := postEnvelope(t, ts.URL, liveMsg)
	if r.StatusCode != http.StatusOK || !strings.Contains(string(ack.Payload), `"delivered_live":true`) {
		t.Fatalf("expected delivered_live:true, got %d %s", r.StatusCode, string(ack.Payload))
	}
	pushed, err := ws.ReadText(1 << 20)
	if err != nil || !strings.Contains(string(pushed), "live HTTP to WS delivery") {
		t.Fatalf("expected pushed live message on WS, got %q (%v)", string(pushed), err)
	}
}
