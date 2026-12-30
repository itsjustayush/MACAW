package core_test

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/itsjustayush/MACAW/core/federation"
	"github.com/itsjustayush/MACAW/core/identity"
	"github.com/itsjustayush/MACAW/core/protocol"
	"github.com/itsjustayush/MACAW/core/transport"
)

func makeSignedCard(ownerID, agentID, visibility string, ownerKP *identity.KeyPair, now time.Time) protocol.AgentCard {
	card := protocol.AgentCard{
		CardType: "macaw.agent-card", Version: "0.1",
		AgentID: agentID, OwnerID: ownerID, DisplayName: agentID,
		Capabilities: []string{"federated_research"}, ProtocolVersions: []string{"0.1"},
		Transports: []string{"http"}, Status: "available", Visibility: visibility,
		TTLSeconds: 120, UpdatedAt: now.Format(time.RFC3339),
	}
	canon, _ := identity.CanonicalizeWithoutSignature(card)
	card.Signature = identity.SignBytes(protocol.DomainAgentCard, canon, ownerKP)
	return card
}

func TestM6FederationDiscoveryRelayAndFailureIsolation(t *testing.T) {
	now := time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC)

	ownerA, _ := identity.GenerateKeyPair()
	hubAKey, _ := identity.GenerateKeyPair()
	devAKey, _ := identity.GenerateKeyPair()

	ownerB, _ := identity.GenerateKeyPair()
	hubBKey, _ := identity.GenerateKeyPair()

	makeCert := func(id, ownerID string, ownerKP *identity.KeyPair, agent, inst string, instKP *identity.KeyPair) *protocol.DelegationCert {
		c := &protocol.DelegationCert{
			CertType: "macaw.delegation", Version: "0.1", CertID: id,
			OwnerID: ownerID, OwnerKeyID: ownerKP.KeyID,
			AgentID: agent, InstanceID: inst,
			InstancePublicKey: instKP.PubB64URL, InstanceKeyID: instKP.KeyID,
			IssuedAt: now.Add(-time.Hour).Format(time.RFC3339), ExpiresAt: now.Add(24 * time.Hour).Format(time.RFC3339),
			AllowedScopes: []string{"*"},
		}
		canon, _ := identity.CanonicalizeWithoutSignature(c)
		c.Signature = identity.SignBytes(protocol.DomainDelegation, canon, ownerKP)
		return c
	}

	// Hub A (local org)
	srvA := transport.NewServer(transport.Config{
		AgentID: "agent.a.dev/hub", InstanceID: "inst_huba", OwnerID: "owner.a.dev/alice",
		OwnerKey: ownerA, InstanceKey: hubAKey,
		DelegationCert: makeCert("ca_hub", "owner.a.dev/alice", ownerA, "agent.a.dev/hub", "inst_huba", hubAKey),
		RequireAuth: true, NowFn: func() time.Time { return now },
	})
	tsA := httptest.NewServer(srvA.Handler())
	defer tsA.Close()

	// Hub B (remote partner org; trusts ownerA so it can verify Hub A's relayed sender envelope)
	srvB := transport.NewServer(transport.Config{
		AgentID: "agent.b.dev/hub", InstanceID: "inst_hubb", OwnerID: "owner.b.dev/bob",
		OwnerKey: ownerB, InstanceKey: hubBKey,
		DelegationCert: makeCert("cb_hub", "owner.b.dev/bob", ownerB, "agent.b.dev/hub", "inst_hubb", hubBKey),
		TrustedOwners:  map[string]ed25519.PublicKey{ownerA.KeyID: ownerA.PublicKey, ownerB.KeyID: ownerB.PublicKey},
		RequireAuth:    true, NowFn: func() time.Time { return now },
	})
	srvB.RegisterTrustedInstance(devAKey.KeyID, devAKey.PublicKey)
	tsB := httptest.NewServer(srvB.Handler())
	defer tsB.Close()

	// Register 3 cards on Hub B: federated (exported), org (NOT exported), private (NOT exported)
	srvB.Registry().Announce(makeSignedCard("owner.b.dev/bob", "agent.b.dev/public-res", "federated", ownerB, now))
	srvB.Registry().Announce(makeSignedCard("owner.b.dev/bob", "agent.b.dev/internal-org", "org", ownerB, now))
	srvB.Registry().Announce(makeSignedCard("owner.b.dev/bob", "agent.b.dev/secret-priv", "private", ownerB, now))

	// 1. Add Hub B as UNTRUSTED first -> sync & relay MUST return 403 POLICY_DENIED
	peerUntrusted, _ := json.Marshal(federation.Peer{
		PeerID: "hub_b", BaseURL: tsB.URL, OwnerKeyB64URL: ownerB.PubB64URL, Trust: federation.TrustUntrusted,
	})
	rAdd, err := http.Post(tsA.URL+"/macaw/v0.1/federation/peers", "application/json", bytes.NewReader(peerUntrusted))
	if err != nil || rAdd.StatusCode != http.StatusCreated {
		t.Fatalf("add peer failed: %v %v", err, rAdd)
	}
	rAdd.Body.Close()

	rSyncDeny, err := http.Post(tsA.URL+"/macaw/v0.1/federation/sync", "application/json", bytes.NewReader([]byte(`{"peer_id":"hub_b"}`)))
	if err != nil || rSyncDeny.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for untrusted peer sync, got %v %v", err, rSyncDeny)
	}
	rSyncDeny.Body.Close()

	// 2. Promote Hub B to trusted_peer -> sync imports ONLY the federated card
	peerTrusted, _ := json.Marshal(federation.Peer{
		PeerID: "hub_b", BaseURL: tsB.URL, OwnerKeyB64URL: ownerB.PubB64URL, Trust: federation.TrustTrustedPeer,
	})
	rAdd2, _ := http.Post(tsA.URL+"/macaw/v0.1/federation/peers", "application/json", bytes.NewReader(peerTrusted))
	rAdd2.Body.Close()

	rSync, err := http.Post(tsA.URL+"/macaw/v0.1/federation/sync", "application/json", bytes.NewReader([]byte(`{"peer_id":"hub_b"}`)))
	if err != nil || rSync.StatusCode != http.StatusOK {
		t.Fatalf("trusted sync failed: %v %v", err, rSync)
	}
	defer rSync.Body.Close()
	var syncBody struct {
		Imported int `json:"imported"`
	}
	_ = json.NewDecoder(rSync.Body).Decode(&syncBody)
	if syncBody.Imported != 1 {
		t.Fatalf("expected exactly 1 federated card imported, got %d", syncBody.Imported)
	}
	if _, ok := srvA.Registry().Get("agent.b.dev/public-res"); !ok {
		t.Fatal("expected federated card agent.b.dev/public-res indexed on Hub A")
	}
	if _, ok := srvA.Registry().Get("agent.b.dev/internal-org"); ok {
		t.Fatal("org card must NOT leak over federation")
	}
	if _, ok := srvA.Registry().Get("agent.b.dev/secret-priv"); ok {
		t.Fatal("private card must NOT leak over federation")
	}

	// 3. Cross-hub byte-preserving envelope relay (Hub A -> Hub B -> inbox of public-res)
	msg := protocol.Envelope{
		Protocol: "macaw", Version: "0.1", MessageID: "msg_fed_1", IdempotencyKey: "idem_fed_1",
		Type: "message", Sender: "agent.a.dev/developer", SenderInstance: "inst_deva",
		Recipient: "agent.b.dev/public-res", ConversationID: "conv_fed",
		Timestamp: now.Format(time.RFC3339),
		Payload:   json.RawMessage(`{"content":"hello across federated hubs"}`),
	}
	_ = identity.SignEnvelope(&msg, devAKey)
	msgBytes, _ := json.Marshal(msg)
	relayBody, _ := json.Marshal(map[string]json.RawMessage{
		"envelope": msgBytes,
	})
	rRelay, err := http.Post(tsA.URL+"/macaw/v0.1/federation/relay", "application/json", bytes.NewReader(relayBody))
	if err != nil || rRelay.StatusCode != http.StatusOK {
		t.Fatalf("federation relay failed: %v %v", err, rRelay)
	}
	rRelay.Body.Close()

	// Verify exact signature & payload landed in Hub B's recipient inbox
	inResp, err := http.Get(tsB.URL + "/macaw/v0.1/inbox?agent_id=agent.b.dev/public-res")
	if err != nil {
		t.Fatal(err)
	}
	defer inResp.Body.Close()
	var inbox struct {
		Messages []protocol.Envelope `json:"messages"`
	}
	_ = json.NewDecoder(inResp.Body).Decode(&inbox)
	if len(inbox.Messages) != 1 || inbox.Messages[0].Signature.Value != msg.Signature.Value {
		t.Fatalf("relayed signature was mutated or missing: %+v", inbox.Messages)
	}

	// 4. Failure isolation: unreachable peer returns 502 TRANSPORT_UNAVAILABLE
	deadPeer, _ := json.Marshal(federation.Peer{
		PeerID: "hub_dead", BaseURL: "http://127.0.0.1:1", Trust: federation.TrustTrustedPeer,
	})
	rDead, _ := http.Post(tsA.URL+"/macaw/v0.1/federation/peers", "application/json", bytes.NewReader(deadPeer))
	rDead.Body.Close()
	deadRelay, _ := json.Marshal(map[string]any{"peer_id": "hub_dead", "envelope": msg})
	rFail, err := http.Post(tsA.URL+"/macaw/v0.1/federation/relay", "application/json", bytes.NewReader(deadRelay))
	if err != nil || rFail.StatusCode != http.StatusBadGateway {
		t.Fatalf("expected 502 TRANSPORT_UNAVAILABLE for dead peer, got %v %v", err, rFail)
	}
	defer rFail.Body.Close()
	var buf bytes.Buffer
	_, _ = buf.ReadFrom(rFail.Body)
	if !strings.Contains(buf.String(), protocol.ErrTransportUnavailable) {
		t.Fatalf("expected TRANSPORT_UNAVAILABLE error code, got %s", buf.String())
	}
}
