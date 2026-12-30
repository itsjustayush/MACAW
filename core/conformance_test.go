package core_test

import (
	"crypto/ed25519"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/itsjustayush/MACAW/core/identity"
	"github.com/itsjustayush/MACAW/core/protocol"
)

const confRoot = "../conformance/v0.1"

type testKeyBundle struct {
	Keys map[string]struct {
		PublicKeyB64URL string `json:"public_key_b64url"`
		KeyID           string `json:"key_id"`
	} `json:"keys"`
}

func loadKeys(t *testing.T) map[string]ed25519.PublicKey {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(confRoot, "keys", "test_keys.json"))
	if err != nil {
		t.Fatalf("read test_keys.json: %v", err)
	}
	var bundle testKeyBundle
	if err := json.Unmarshal(b, &bundle); err != nil {
		t.Fatalf("parse test_keys.json: %v", err)
	}
	out := make(map[string]ed25519.PublicKey)
	for label, info := range bundle.Keys {
		pub, err := identity.ParsePublicKey(info.PublicKeyB64URL)
		if err != nil {
			t.Fatalf("parse pubkey %s: %v", label, err)
		}
		if got := identity.ComputeKeyID(pub); got != info.KeyID {
			t.Fatalf("key_id mismatch for %s: got %s want %s", label, got, info.KeyID)
		}
		out[label] = pub
	}
	return out
}

func readValid(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(confRoot, "vectors", "valid", name))
	if err != nil {
		t.Fatalf("read valid/%s: %v", name, err)
	}
	return b
}

func readInvalid(t *testing.T, name string) json.RawMessage {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(confRoot, "vectors", "invalid", name))
	if err != nil {
		t.Fatalf("read invalid/%s: %v", name, err)
	}
	var wrap struct {
		Document json.RawMessage `json:"document"`
	}
	if err := json.Unmarshal(b, &wrap); err != nil {
		t.Fatalf("parse invalid/%s: %v", name, err)
	}
	return wrap.Document
}

func TestConformanceJCSCanonicalization(t *testing.T) {
	raw := readValid(t, "jcs_canonicalization.json")
	var vec struct {
		Input         json.RawMessage `json:"input"`
		CanonicalUTF8 string          `json:"canonical_utf8"`
		SHA256        string          `json:"sha256"`
	}
	if err := json.Unmarshal(raw, &vec); err != nil {
		t.Fatalf("parse jcs vector: %v", err)
	}
	got, err := identity.CanonicalizeJSON(vec.Input)
	if err != nil {
		t.Fatalf("canonicalize: %v", err)
	}
	if string(got) != vec.CanonicalUTF8 {
		t.Fatalf("JCS mismatch:\ngot:  %s\nwant: %s", string(got), vec.CanonicalUTF8)
	}
	if gotHash := identity.SHA256Prefixed(got); gotHash != vec.SHA256 {
		t.Fatalf("JCS sha256 mismatch: got %s want %s", gotHash, vec.SHA256)
	}
}

func TestConformanceDelegationCertsAndAgentCard(t *testing.T) {
	keys := loadKeys(t)
	ownerPub := keys["owner.local/alice"]
	refNow := time.Date(2026, 12, 30, 7, 30, 0, 0, time.UTC)

	for _, name := range []string{"delegation_developer.json", "delegation_researcher.json"} {
		raw := readValid(t, name)
		var cert protocol.DelegationCert
		if err := json.Unmarshal(raw, &cert); err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		if pe := identity.VerifyDelegationCert(&cert, raw, ownerPub, refNow); pe != nil {
			t.Fatalf("delegation %s failed: %v", name, pe)
		}
	}

	cardRaw := readValid(t, "agent_card_researcher.json")
	var card protocol.AgentCard
	if err := json.Unmarshal(cardRaw, &card); err != nil {
		t.Fatalf("parse agent card: %v", err)
	}
	if !identity.VerifyRawObject(protocol.DomainAgentCard, cardRaw, card.Signature, ownerPub) {
		t.Fatal("agent_card_researcher.json signature failed")
	}
}

func TestConformanceCapabilityTokens(t *testing.T) {
	keys := loadKeys(t)
	rootRaw := readValid(t, "capability_root.json")
	childRaw := readValid(t, "capability_attenuated.json")

	var rootTok, childTok protocol.CapabilityToken
	if err := json.Unmarshal(rootRaw, &rootTok); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(childRaw, &childTok); err != nil {
		t.Fatal(err)
	}
	if !identity.VerifyRawObject(protocol.DomainCapability, rootRaw, rootTok.Signature, keys["inst_dev001"]) {
		t.Fatal("root capability token signature invalid")
	}
	if !identity.VerifyRawObject(protocol.DomainCapability, childRaw, childTok.Signature, keys["inst_res001"]) {
		t.Fatal("child capability token signature invalid")
	}
	if pe := identity.VerifyCapabilityAttenuation(&rootTok, &childTok); pe != nil {
		t.Fatalf("expected valid attenuation, got %v", pe)
	}
}

func TestConformanceSignedEnvelopesAndHandshake(t *testing.T) {
	keys := loadKeys(t)
	files := []string{
		"handshake_hello.json",
		"handshake_accept.json",
		"task_request.json",
		"task_update_accepted.json",
		"task_complete.json",
		"context_sync_delta.json",
		"message_simple.json",
		"agent_discover_query.json",
	}
	envs := make(map[string]protocol.Envelope)
	raws := make(map[string][]byte)
	for _, f := range files {
		raw := readValid(t, f)
		var env protocol.Envelope
		if err := json.Unmarshal(raw, &env); err != nil {
			t.Fatalf("parse %s: %v", f, err)
		}
		if pe := protocol.ValidateEnvelopeStructure(&env); pe != nil {
			t.Fatalf("validate structure %s: %v", f, pe)
		}
		pub := keys[env.SenderInstance]
		if !identity.VerifyRawObject(protocol.DomainEnvelope, raw, env.Signature, pub) {
			t.Fatalf("Go failed to verify Python-signed envelope %s", f)
		}
		envs[f] = env
		raws[f] = raw
	}

	// Verify mutual handshake nonce signature binding.
	var hello, accept protocol.HandshakePayload
	_ = json.Unmarshal(envs["handshake_hello.json"].Payload, &hello)
	_ = json.Unmarshal(envs["handshake_accept.json"].Payload, &accept)
	if accept.PeerNonce != hello.Nonce {
		t.Fatal("peer_nonce mismatch")
	}
	if !identity.VerifyNonceSignature(hello.Nonce, accept.PeerNonceSignature, keys["inst_res001"]) {
		t.Fatal("peer_nonce_signature verification failed")
	}

	// Verify task event hash chain.
	reqCanon, _ := identity.StripSignatureAndCanonicalize(raws["task_request.json"])
	updCanon, _ := identity.StripSignatureAndCanonicalize(raws["task_update_accepted.json"])
	var upd protocol.TaskUpdatePayload
	_ = json.Unmarshal(envs["task_update_accepted.json"].Payload, &upd)
	if upd.PrevEventHash != identity.SHA256Prefixed(reqCanon) {
		t.Fatal("task_update prev_event_hash mismatch")
	}
	if !protocol.IsValidTaskTransition(upd.FromState, upd.ToState) {
		t.Fatalf("expected valid transition %s -> %s", upd.FromState, upd.ToState)
	}
	var cmp struct {
		PrevEventHash string `json:"prev_event_hash"`
	}
	_ = json.Unmarshal(envs["task_complete.json"].Payload, &cmp)
	if cmp.PrevEventHash != identity.SHA256Prefixed(updCanon) {
		t.Fatal("task_complete prev_event_hash mismatch")
	}
}

func TestConformanceHLCOrdering(t *testing.T) {
	raw := readValid(t, "hlc_ordering.json")
	var vec struct {
		Cases []struct {
			A           protocol.HLC `json:"a"`
			B           protocol.HLC `json:"b"`
			ExpectedCmp int          `json:"expected_cmp"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &vec); err != nil {
		t.Fatal(err)
	}
	for i, c := range vec.Cases {
		if got := protocol.CompareHLC(c.A, c.B); got != c.ExpectedCmp {
			t.Fatalf("HLC case %d: got %d want %d", i, got, c.ExpectedCmp)
		}
	}
}

func TestConformanceInvalidVectorsRejected(t *testing.T) {
	keys := loadKeys(t)

	// 1. tampered_envelope
	tamperedRaw := readInvalid(t, "tampered_envelope.json")
	var tampered protocol.Envelope
	_ = json.Unmarshal(tamperedRaw, &tampered)
	if identity.VerifyRawObject(protocol.DomainEnvelope, tamperedRaw, tampered.Signature, keys[tampered.SenderInstance]) {
		t.Fatal("tampered envelope should have failed signature verification")
	}

	// 2. escalated_capability
	var rootTok, escalatedTok protocol.CapabilityToken
	_ = json.Unmarshal(readValid(t, "capability_root.json"), &rootTok)
	_ = json.Unmarshal(readInvalid(t, "escalated_capability.json"), &escalatedTok)
	if pe := identity.VerifyCapabilityAttenuation(&rootTok, &escalatedTok); pe == nil || pe.Code != protocol.ErrPermissionDenied {
		t.Fatalf("expected PERMISSION_DENIED, got %v", pe)
	}

	// 3. invalid_task_transition
	var badEnv protocol.Envelope
	_ = json.Unmarshal(readInvalid(t, "invalid_task_transition.json"), &badEnv)
	var badTU protocol.TaskUpdatePayload
	_ = json.Unmarshal(badEnv.Payload, &badTU)
	if protocol.IsValidTaskTransition(badTU.FromState, badTU.ToState) {
		t.Fatalf("expected %s -> %s to be rejected", badTU.FromState, badTU.ToState)
	}

	// 4. expired_delegation_cert
	expRaw := readInvalid(t, "expired_delegation_cert.json")
	var expCert protocol.DelegationCert
	_ = json.Unmarshal(expRaw, &expCert)
	refNow := time.Date(2026, 12, 30, 7, 0, 0, 0, time.UTC)
	if pe := identity.VerifyDelegationCert(&expCert, expRaw, keys["owner.local/alice"], refNow); pe == nil || pe.Code != protocol.ErrIdentityInvalid {
		t.Fatalf("expected IDENTITY_INVALID for expired cert, got %v", pe)
	}

	// 5. bad_schema_envelope
	var schemaBad protocol.Envelope
	_ = json.Unmarshal(readInvalid(t, "bad_schema_envelope.json"), &schemaBad)
	if pe := protocol.ValidateEnvelopeStructure(&schemaBad); pe == nil {
		t.Fatal("expected bad_schema_envelope to fail validation")
	}
}
