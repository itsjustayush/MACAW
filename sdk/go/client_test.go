package macaw_test

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/itsjustayush/MACAW/core/identity"
	"github.com/itsjustayush/MACAW/core/protocol"
	"github.com/itsjustayush/MACAW/core/transport"
	macaw "github.com/itsjustayush/MACAW/sdk/go"
)

func TestGoSDKHandshakeDiscoverAndLiveMessaging(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	ownerKP, _ := identity.GenerateKeyPair()
	hubKP, _ := identity.GenerateKeyPair()
	now := time.Now().UTC()
	hubCert := &protocol.DelegationCert{
		CertType:          "macaw.delegation",
		Version:           protocol.ProtocolVersion,
		CertID:            "cert_hub",
		OwnerID:           "owner.local/alice",
		OwnerKeyID:        ownerKP.KeyID,
		AgentID:           "agent.local/hub",
		InstanceID:        "inst_hub001",
		InstancePublicKey: hubKP.PubB64URL,
		InstanceKeyID:     hubKP.KeyID,
		IssuedAt:          now.Add(-time.Minute).Format(time.RFC3339),
		ExpiresAt:         now.Add(24 * time.Hour).Format(time.RFC3339),
		AllowedScopes:     []string{"*"},
	}
	canon, _ := identity.CanonicalizeWithoutSignature(hubCert)
	hubCert.Signature = identity.SignBytes(protocol.DomainDelegation, canon, ownerKP)

	srv := transport.NewServer(transport.Config{
		AgentID:        "agent.local/hub",
		InstanceID:     "inst_hub001",
		OwnerID:        "owner.local/alice",
		OwnerKey:       ownerKP,
		InstanceKey:    hubKP,
		DelegationCert: hubCert,
		RequireAuth:    true,
	})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	dev, err := macaw.NewClient(macaw.Config{AgentID: "agent.local/dev", OwnerKey: ownerKP})
	if err != nil {
		t.Fatal(err)
	}
	defer dev.Close()

	res, err := macaw.NewClient(macaw.Config{AgentID: "agent.local/res", OwnerKey: ownerKP})
	if err != nil {
		t.Fatal(err)
	}
	defer res.Close()

	if _, err := dev.Connect(ctx, ts.URL, "http"); err != nil {
		t.Fatalf("dev connect: %v", err)
	}
	if _, err := res.Connect(ctx, ts.URL, "websocket"); err != nil {
		t.Fatalf("res ws connect: %v", err)
	}

	if err := res.Register(ctx, "Research Agent", []string{"research", "analysis"}, "org"); err != nil {
		t.Fatalf("res register: %v", err)
	}
	found, err := dev.Discover(ctx, []string{"research"})
	if err != nil || len(found) != 1 || found[0].AgentID != "agent.local/res" {
		t.Fatalf("discover mismatch: %v %+v", err, found)
	}

	if _, err := dev.Send(ctx, "agent.local/res", "hello from Go SDK", "conv_go"); err != nil {
		t.Fatalf("dev send: %v", err)
	}
	pushed, err := res.ReadWS()
	if err != nil || !strings.Contains(string(pushed.Payload), "hello from Go SDK") {
		t.Fatalf("res ws read failed: %v %s", err, string(pushed.Payload))
	}
}
