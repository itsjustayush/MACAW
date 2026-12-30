package identity

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/itsjustayush/MACAW/core/protocol"
)

// KeyPair wraps an Ed25519 keypair with its MACAW sha256: key_id thumbprint.
type KeyPair struct {
	PublicKey ed25519.PublicKey
	Private   ed25519.PrivateKey
	KeyID     string
	PubB64URL string
}

// GenerateKeyPair creates a fresh random Ed25519 keypair.
func GenerateKeyPair() (*KeyPair, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return &KeyPair{
		PublicKey: pub,
		Private:   priv,
		KeyID:     ComputeKeyID(pub),
		PubB64URL: base64.RawURLEncoding.EncodeToString(pub),
	}, nil
}

// KeyPairFromSeed constructs a deterministic Ed25519 keypair from a 32-byte seed.
func KeyPairFromSeed(seed []byte) (*KeyPair, error) {
	if len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("expected %d-byte seed, got %d", ed25519.SeedSize, len(seed))
	}
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)
	return &KeyPair{
		PublicKey: pub,
		Private:   priv,
		KeyID:     ComputeKeyID(pub),
		PubB64URL: base64.RawURLEncoding.EncodeToString(pub),
	}, nil
}

// ComputeKeyID returns "sha256:<64-lower-hex>" over raw 32-byte Ed25519 pubkey bytes.
func ComputeKeyID(pub []byte) string {
	return SHA256Prefixed(pub)
}

// SHA256Prefixed computes "sha256:<64-lower-hex>" over raw bytes.
func SHA256Prefixed(data []byte) string {
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// ParsePublicKey decodes an unpadded base64url 32-byte Ed25519 public key.
func ParsePublicKey(b64 string) (ed25519.PublicKey, error) {
	raw, err := base64.RawURLEncoding.DecodeString(b64)
	if err != nil {
		return nil, fmt.Errorf("decode public key: %w", err)
	}
	if len(raw) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("invalid public key length: %d", len(raw))
	}
	return ed25519.PublicKey(raw), nil
}

// CanonicalizeJSON serializes raw JSON bytes using RFC 8785-compatible rules:
// sorted object keys (UTF-16 code-unit order), compact separators, UTF-8 without HTML escaping.
func CanonicalizeJSON(raw []byte) ([]byte, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var val any
	if err := dec.Decode(&val); err != nil {
		return nil, err
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return nil, fmt.Errorf("unexpected trailing JSON data")
	}
	var buf bytes.Buffer
	if err := writeCanonical(&buf, val); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// CanonicalizeWithoutSignature marshals v, strips the top-level "signature" field,
// and returns RFC 8785 canonical JSON bytes.
func CanonicalizeWithoutSignature(v any) ([]byte, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	return StripSignatureAndCanonicalize(raw)
}

// StripSignatureAndCanonicalize removes the top-level "signature" member from raw JSON
// object bytes and returns canonicalized UTF-8 bytes.
func StripSignatureAndCanonicalize(raw []byte) ([]byte, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil {
		return nil, err
	}
	delete(m, "signature")
	var buf bytes.Buffer
	if err := writeCanonical(&buf, m); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func writeJSONString(buf *bytes.Buffer, s string) error {
	var tmp bytes.Buffer
	enc := json.NewEncoder(&tmp)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(s); err != nil {
		return err
	}
	b := tmp.Bytes()
	if len(b) > 0 && b[len(b)-1] == '\n' {
		b = b[:len(b)-1]
	}
	buf.Write(b)
	return nil
}

func lessUTF16(a, b string) bool {
	ua := utf16.Encode([]rune(a))
	ub := utf16.Encode([]rune(b))
	n := len(ua)
	if len(ub) < n {
		n = len(ub)
	}
	for i := 0; i < n; i++ {
		if ua[i] != ub[i] {
			return ua[i] < ub[i]
		}
	}
	return len(ua) < len(ub)
}

func writeCanonical(buf *bytes.Buffer, v any) error {
	switch x := v.(type) {
	case nil:
		buf.WriteString("null")
	case bool:
		if x {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
	case json.Number:
		// Normalize exact integers without decimal suffixes while preserving json.Number representation.
		s := x.String()
		if strings.ContainsAny(s, ".eE") {
			if f, err := x.Float64(); err == nil {
				b, err := json.Marshal(f)
				if err != nil {
					return err
				}
				buf.Write(b)
				return nil
			}
		}
		buf.WriteString(s)
	case string:
		return writeJSONString(buf, x)
	case []any:
		buf.WriteByte('[')
		for i, elem := range x {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeCanonical(buf, elem); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool { return lessUTF16(keys[i], keys[j]) })
		buf.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeJSONString(buf, k); err != nil {
				return err
			}
			buf.WriteByte(':')
			if err := writeCanonical(buf, x[k]); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
	default:
		b, err := json.Marshal(x)
		if err != nil {
			return err
		}
		return writeCanonical(buf, b)
	}
	return nil
}

// SignBytes creates a domain-separated Ed25519 Signature over payload.
func SignBytes(domain string, canonical []byte, kp *KeyPair) *protocol.Signature {
	input := make([]byte, 0, len(domain)+1+len(canonical))
	input = append(input, domain...)
	input = append(input, '\n')
	input = append(input, canonical...)
	sig := ed25519.Sign(kp.Private, input)
	return &protocol.Signature{
		Alg:   "ed25519",
		KeyID: kp.KeyID,
		Value: base64.RawURLEncoding.EncodeToString(sig),
	}
}

// VerifyBytes verifies a domain-separated Ed25519 signature over canonical bytes.
func VerifyBytes(domain string, canonical []byte, sig *protocol.Signature, pub ed25519.PublicKey) bool {
	if sig == nil || sig.Alg != "ed25519" {
		return false
	}
	if ComputeKeyID(pub) != sig.KeyID {
		return false
	}
	rawSig, err := base64.RawURLEncoding.DecodeString(sig.Value)
	if err != nil || len(rawSig) != ed25519.SignatureSize {
		return false
	}
	input := make([]byte, 0, len(domain)+1+len(canonical))
	input = append(input, domain...)
	input = append(input, '\n')
	input = append(input, canonical...)
	return ed25519.Verify(pub, input, rawSig)
}

// VerifyRawObject verifies the signature of a raw JSON object document (envelope, cert, card, token).
func VerifyRawObject(domain string, raw []byte, sig *protocol.Signature, pub ed25519.PublicKey) bool {
	canonical, err := StripSignatureAndCanonicalize(raw)
	if err != nil {
		return false
	}
	return VerifyBytes(domain, canonical, sig, pub)
}

// SignEnvelope signs a protocol.Envelope in place and returns canonical bytes.
func SignEnvelope(env *protocol.Envelope, kp *KeyPair) error {
	env.Signature = nil
	canonical, err := CanonicalizeWithoutSignature(env)
	if err != nil {
		return err
	}
	env.Signature = SignBytes(protocol.DomainEnvelope, canonical, kp)
	return nil
}

// SignNonce signs a handshake challenge nonce using DomainHandshakeNonce.
func SignNonce(nonce string, kp *KeyPair) *protocol.Signature {
	return SignBytes(protocol.DomainHandshakeNonce, []byte(nonce), kp)
}

// VerifyNonceSignature verifies a peer's signature over a handshake nonce.
func VerifyNonceSignature(nonce string, sig *protocol.Signature, pub ed25519.PublicKey) bool {
	return VerifyBytes(protocol.DomainHandshakeNonce, []byte(nonce), sig, pub)
}

// VerifyDelegationCert validates structure, thumbprint, validity window, and Owner signature.
func VerifyDelegationCert(cert *protocol.DelegationCert, raw []byte, ownerPub ed25519.PublicKey, now time.Time) *protocol.ProtocolError {
	if cert == nil || cert.CertType != "macaw.delegation" || cert.Version != protocol.ProtocolVersion {
		return &protocol.ProtocolError{Code: protocol.ErrIdentityInvalid, Message: "invalid delegation cert type/version"}
	}
	instPub, err := ParsePublicKey(cert.InstancePublicKey)
	if err != nil {
		return &protocol.ProtocolError{Code: protocol.ErrIdentityInvalid, Message: "invalid instance public key"}
	}
	if ComputeKeyID(instPub) != cert.InstanceKeyID {
		return &protocol.ProtocolError{Code: protocol.ErrIdentityInvalid, Message: "instance_key_id thumbprint mismatch"}
	}
	issued, err1 := time.Parse(time.RFC3339Nano, cert.IssuedAt)
	expires, err2 := time.Parse(time.RFC3339Nano, cert.ExpiresAt)
	if err1 != nil || err2 != nil {
		return &protocol.ProtocolError{Code: protocol.ErrIdentityInvalid, Message: "invalid delegation cert timestamps"}
	}
	if now.Add(protocol.DefaultClockSkew).Before(issued) || !now.Add(-protocol.DefaultClockSkew).Before(expires) {
		return &protocol.ProtocolError{Code: protocol.ErrIdentityInvalid, Message: "delegation cert expired or not yet valid"}
	}
	var canonical []byte
	if len(raw) > 0 {
		canonical, err = StripSignatureAndCanonicalize(raw)
	} else {
		canonical, err = CanonicalizeWithoutSignature(cert)
	}
	if err != nil || !VerifyBytes(protocol.DomainDelegation, canonical, cert.Signature, ownerPub) {
		return &protocol.ProtocolError{Code: protocol.ErrSignatureInvalid, Message: "delegation cert signature verification failed"}
	}
	return nil
}

// VerifyCapabilityAttenuation checks child token obeys parent constraints.
func VerifyCapabilityAttenuation(parent, child *protocol.CapabilityToken) *protocol.ProtocolError {
	if parent == nil || child == nil {
		return &protocol.ProtocolError{Code: protocol.ErrPermissionDenied, Message: "missing capability token"}
	}
	if !parent.Delegatable {
		return &protocol.ProtocolError{Code: protocol.ErrPermissionDenied, Message: "parent capability token is not delegatable"}
	}
	if child.ParentTokenID == nil || *child.ParentTokenID != parent.TokenID {
		return &protocol.ProtocolError{Code: protocol.ErrPermissionDenied, Message: "parent_token_id mismatch"}
	}
	if child.ProjectID != parent.ProjectID {
		return &protocol.ProtocolError{Code: protocol.ErrPermissionDenied, Message: "child token changes project scope"}
	}
	parentPerms := make(map[string]bool, len(parent.Permissions))
	for _, p := range parent.Permissions {
		parentPerms[p] = true
	}
	for _, p := range child.Permissions {
		if !parentPerms[p] && !parentPerms["*"] {
			return &protocol.ProtocolError{Code: protocol.ErrPermissionDenied, Message: "permission escalation denied: " + p}
		}
	}
	pExp, err1 := time.Parse(time.RFC3339Nano, parent.ExpiresAt)
	cExp, err2 := time.Parse(time.RFC3339Nano, child.ExpiresAt)
	if err1 != nil || err2 != nil || cExp.After(pExp) {
		return &protocol.ProtocolError{Code: protocol.ErrPermissionDenied, Message: "child token expires after parent"}
	}
	return nil
}

// RandomNonceB64URL generates a 32-byte cryptographically random unpadded base64url nonce.
func RandomNonceB64URL() (string, error) {
	buf := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}
