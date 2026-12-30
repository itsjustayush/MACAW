package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"time"

	"github.com/itsjustayush/MACAW/core/identity"
	"github.com/itsjustayush/MACAW/core/protocol"
	"github.com/itsjustayush/MACAW/core/storage"
	"github.com/itsjustayush/MACAW/core/transport"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:7700", "listen address")
	agentID := flag.String("agent-id", "agent.local/hub", "hub logical agent_id")
	ownerID := flag.String("owner-id", "owner.local/alice", "hub owner_id")
	dataDir := flag.String("data-dir", "", "optional directory for persistent WAL storage (events.wal.jsonl)")
	hubToken := flag.String("hub-token", os.Getenv("MACAW_HUB_TOKEN"), "optional bearer token protecting API/WS (or MACAW_HUB_TOKEN env)")
	enforceCaps := flag.Bool("enforce-caps", false, "enforce signed capability tokens on context.sync and task.*")
	devTestOwner := flag.Bool("trust-test-owner", false, "trust the TEST-ONLY conformance owner seed (owner.local/alice) for local testing")
	trustOwnerKey := flag.String("trust-owner-key", "", "optional base64url 32-byte Ed25519 owner public key to trust")
	trustOwnerFile := flag.String("trust-owner-file", "", "optional path to JSON KeyFile or base64url public key file to trust")
	flag.Parse()

	ownerKP, err := identity.GenerateKeyPair()
	if err != nil {
		log.Fatalf("generate owner key: %v", err)
	}
	instKP, err := identity.GenerateKeyPair()
	if err != nil {
		log.Fatalf("generate instance key: %v", err)
	}
	now := time.Now().UTC()
	deleg := &protocol.DelegationCert{
		CertType:          "macaw.delegation",
		Version:           protocol.ProtocolVersion,
		CertID:            "cert_hub_001",
		OwnerID:           *ownerID,
		OwnerKeyID:        ownerKP.KeyID,
		AgentID:           *agentID,
		InstanceID:        "inst_hub001",
		InstancePublicKey: instKP.PubB64URL,
		InstanceKeyID:     instKP.KeyID,
		IssuedAt:          now.Add(-time.Minute).Format(time.RFC3339),
		ExpiresAt:         now.Add(365 * 24 * time.Hour).Format(time.RFC3339),
		AllowedScopes:     []string{"*"},
	}
	canon, err := identity.CanonicalizeWithoutSignature(deleg)
	if err != nil {
		log.Fatalf("canonicalize hub cert: %v", err)
	}
	deleg.Signature = identity.SignBytes(protocol.DomainDelegation, canon, ownerKP)

	trustedOwners := map[string]ed25519.PublicKey{
		ownerKP.KeyID: ownerKP.PublicKey,
	}
	if *trustOwnerKey != "" {
		pub, err := identity.ParsePublicKey(*trustOwnerKey)
		if err != nil {
			log.Fatalf("invalid --trust-owner-key: %v", err)
		}
		kid := identity.ComputeKeyID(pub)
		trustedOwners[kid] = pub
		log.Printf("Trusting configured owner key %s", kid)
	}
	if *trustOwnerFile != "" {
		pub, kid, err := identity.LoadPublicKeyFile(*trustOwnerFile)
		if err != nil {
			log.Fatalf("invalid --trust-owner-file: %v", err)
		}
		trustedOwners[kid] = pub
		log.Printf("Trusting owner key from file: %s", kid)
	}
	if *devTestOwner {
		seed := sha256.Sum256([]byte("macaw:test-only-seed:v0.1:owner.local/alice"))
		testOwner, err := identity.KeyPairFromSeed(seed[:])
		if err != nil {
			log.Fatalf("derive test owner key: %v", err)
		}
		trustedOwners[testOwner.KeyID] = testOwner.PublicKey
		log.Printf("WARNING: trusting TEST-ONLY owner key %s (owner.local/alice)", testOwner.KeyID)
	}

	var wal storage.Store
	if *dataDir != "" {
		w, err := storage.OpenWAL(*dataDir)
		if err != nil {
			log.Fatalf("open WAL store: %v", err)
		}
		defer w.Close()
		wal = w
		log.Printf("Persistent WAL enabled: %s", w.Path())
	}

	srv := transport.NewServer(transport.Config{
		AgentID:             *agentID,
		InstanceID:          "inst_hub001",
		OwnerID:             *ownerID,
		OwnerKey:            ownerKP,
		InstanceKey:         instKP,
		DelegationCert:      deleg,
		TrustedOwners:       trustedOwners,
		RequireAuth:         true,
		HubToken:            *hubToken,
		EnforceCapabilities: *enforceCaps,
		Store:               wal,
	})

	info, _ := json.Marshal(map[string]any{
		"listen":        *addr,
		"agent_id":      *agentID,
		"hub_key_id":    instKP.KeyID,
		"owner_key_id":  ownerKP.KeyID,
		"persistent":    wal != nil,
		"bearer_auth":   *hubToken != "",
		"enforce_caps":  *enforceCaps,
	})
	fmt.Printf("MACAW v0.1 core server starting: %s\n", string(info))
	log.Fatal(http.ListenAndServe(*addr, srv.Handler()))
}
