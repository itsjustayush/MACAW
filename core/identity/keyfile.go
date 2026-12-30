package identity

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// KeyFile is the on-disk JSON format for MACAW Ed25519 owner or instance keypairs.
// Private seeds are written with 0600 file permissions.
type KeyFile struct {
	Version         string `json:"version"`
	Role            string `json:"role"` // "owner" | "instance"
	OwnerID         string `json:"owner_id"`
	AgentID         string `json:"agent_id,omitempty"`
	KeyID           string `json:"key_id"`
	PublicKeyB64URL string `json:"public_key_b64url"`
	SeedB64URL      string `json:"seed_b64url"`
	CreatedAt       string `json:"created_at"`
}

// SaveKeyFile persists an Ed25519 KeyPair to disk with restrictive 0600 permissions.
func SaveKeyFile(path, role, ownerID, agentID string, kp *KeyPair) (*KeyFile, error) {
	if kp == nil {
		return nil, fmt.Errorf("nil keypair")
	}
	if len(kp.Private) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("invalid private key size")
	}
	seed := kp.Private.Seed()
	kf := &KeyFile{
		Version:         "0.1",
		Role:            role,
		OwnerID:         ownerID,
		AgentID:         agentID,
		KeyID:           kp.KeyID,
		PublicKeyB64URL: kp.PubB64URL,
		SeedB64URL:      base64.RawURLEncoding.EncodeToString(seed),
		CreatedAt:       time.Now().UTC().Format(time.RFC3339),
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	b, err := json.MarshalIndent(kf, "", "  ")
	if err != nil {
		return nil, err
	}
	b = append(b, '\n')
	if err := os.WriteFile(path, b, 0o600); err != nil {
		return nil, err
	}
	return kf, nil
}

// LoadKeyFile loads an Ed25519 KeyPair and its metadata from a KeyFile JSON document.
func LoadKeyFile(path string) (*KeyFile, *KeyPair, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	var kf KeyFile
	if err := json.Unmarshal(raw, &kf); err != nil {
		return nil, nil, fmt.Errorf("parse key file %s: %w", path, err)
	}
	seed, err := base64.RawURLEncoding.DecodeString(kf.SeedB64URL)
	if err != nil {
		return nil, nil, fmt.Errorf("decode seed in %s: %w", path, err)
	}
	kp, err := KeyPairFromSeed(seed)
	if err != nil {
		return nil, nil, err
	}
	if kf.KeyID != "" && kp.KeyID != kf.KeyID {
		return nil, nil, fmt.Errorf("key_id mismatch in %s: got %s want %s", path, kp.KeyID, kf.KeyID)
	}
	return &kf, kp, nil
}

// LoadPublicKeyFile loads a base64url public key from either a raw text file or a KeyFile JSON document.
func LoadPublicKeyFile(path string) (ed25519.PublicKey, string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, "", err
	}
	var kf KeyFile
	if json.Unmarshal(raw, &kf) == nil && kf.PublicKeyB64URL != "" {
		pub, err := ParsePublicKey(kf.PublicKeyB64URL)
		if err != nil {
			return nil, "", err
		}
		return pub, ComputeKeyID(pub), nil
	}
	pub, err := ParsePublicKey(string(trimSpaceBytes(raw)))
	if err != nil {
		return nil, "", err
	}
	return pub, ComputeKeyID(pub), nil
}

func trimSpaceBytes(b []byte) []byte {
	start, end := 0, len(b)
	for start < end && (b[start] == ' ' || b[start] == '\t' || b[start] == '\r' || b[start] == '\n') {
		start++
	}
	for end > start && (b[end-1] == ' ' || b[end-1] == '\t' || b[end-1] == '\r' || b[end-1] == '\n') {
		end--
	}
	return b[start:end]
}
