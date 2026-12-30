package federation

import (
	"crypto/ed25519"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/itsjustayush/MACAW/core/identity"
	"github.com/itsjustayush/MACAW/core/protocol"
)

// TrustPolicy matches specification/federation.md section 4.
type TrustPolicy string

const (
	TrustUntrusted        TrustPolicy = "untrusted"
	TrustVerifiedIdentity TrustPolicy = "verified_identity"
	TrustScopedPartner    TrustPolicy = "scoped_partner"
	TrustTrustedPeer      TrustPolicy = "trusted_peer"
)

// ValidTrustPolicy checks whether p is a known domain trust policy.
func ValidTrustPolicy(p TrustPolicy) bool {
	switch p {
	case TrustUntrusted, TrustVerifiedIdentity, TrustScopedPartner, TrustTrustedPeer:
		return true
	default:
		return false
	}
}

// Peer describes a remote federated MACAW hub and its explicit domain trust level.
type Peer struct {
	PeerID         string      `json:"peer_id"`
	BaseURL        string      `json:"base_url"`
	OwnerKeyB64URL string      `json:"owner_key_b64url,omitempty"`
	OwnerKeyID     string      `json:"owner_key_id,omitempty"`
	Trust          TrustPolicy `json:"trust"`
	BearerToken    string      `json:"bearer_token,omitempty"`
	AddedAt        string      `json:"added_at"`
	LastSyncAt     string      `json:"last_sync_at,omitempty"`
}

// Manager tracks federated peer hubs and remote federated Agent Cards.
type Manager struct {
	mu          sync.RWMutex
	peers       map[string]Peer
	peerPubs    map[string]ed25519.PublicKey // owner_key_id -> pubkey
	remoteCards map[string]string            // agent_id -> origin peer_id
	nowFn       func() time.Time
}

// New creates a new federation Manager.
func New() *Manager {
	return &Manager{
		peers:       make(map[string]Peer),
		peerPubs:    make(map[string]ed25519.PublicKey),
		remoteCards: make(map[string]string),
		nowFn:       time.Now,
	}
}

// AddPeer registers or updates a remote peer hub. Default trust is always "untrusted".
func (m *Manager) AddPeer(p Peer) (Peer, *protocol.ProtocolError) {
	p.PeerID = strings.TrimSpace(p.PeerID)
	p.BaseURL = strings.TrimRight(strings.TrimSpace(p.BaseURL), "/")
	if p.PeerID == "" || p.BaseURL == "" {
		return Peer{}, &protocol.ProtocolError{Code: protocol.ErrSchemaInvalid, Message: "peer_id and base_url are required"}
	}
	if p.Trust == "" {
		p.Trust = TrustUntrusted
	}
	if !ValidTrustPolicy(p.Trust) {
		return Peer{}, &protocol.ProtocolError{Code: protocol.ErrSchemaInvalid, Message: "invalid trust policy: " + string(p.Trust)}
	}
	var pub ed25519.PublicKey
	if p.OwnerKeyB64URL != "" {
		var err error
		pub, err = identity.ParsePublicKey(p.OwnerKeyB64URL)
		if err != nil {
			return Peer{}, &protocol.ProtocolError{Code: protocol.ErrIdentityInvalid, Message: "invalid peer owner_key_b64url"}
		}
		p.OwnerKeyID = identity.ComputeKeyID(pub)
	}
	p.AddedAt = m.nowFn().UTC().Format(time.RFC3339)

	m.mu.Lock()
	defer m.mu.Unlock()
	m.peers[p.PeerID] = p
	if pub != nil {
		m.peerPubs[p.OwnerKeyID] = pub
	}
	return redactPeer(p), nil
}

// GetPeer retrieves a peer (including its bearer token for internal outbound requests).
func (m *Manager) GetPeer(peerID string) (Peer, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	p, ok := m.peers[peerID]
	return p, ok
}

// GetPeerPublicKey retrieves a pinned public key by key_id.
func (m *Manager) GetPeerPublicKey(keyID string) (ed25519.PublicKey, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	pub, ok := m.peerPubs[keyID]
	return pub, ok
}

// ListPeers returns all configured peers with bearer tokens redacted.
func (m *Manager) ListPeers() []Peer {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]Peer, 0, len(m.peers))
	for _, p := range m.peers {
		out = append(out, redactPeer(p))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].PeerID < out[j].PeerID })
	return out
}

// MarkSynced records a successful discovery sync timestamp.
func (m *Manager) MarkSynced(peerID string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if p, ok := m.peers[peerID]; ok {
		p.LastSyncAt = m.nowFn().UTC().Format(time.RFC3339)
		m.peers[peerID] = p
	}
}

// RecordRemoteCard attributes an imported federated AgentCard to its origin peer hub.
func (m *Manager) RecordRemoteCard(agentID, peerID string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.remoteCards[agentID] = peerID
}

// OriginForAgent returns the remote peer_id owning agentID, if imported via federation.
func (m *Manager) OriginForAgent(agentID string) (string, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	pid, ok := m.remoteCards[agentID]
	return pid, ok
}

// CanSyncDiscovery allows directory sync only from verified_identity, scoped_partner, or trusted_peer.
func (m *Manager) CanSyncDiscovery(peerID string) (Peer, *protocol.ProtocolError) {
	p, ok := m.GetPeer(peerID)
	if !ok {
		return Peer{}, &protocol.ProtocolError{Code: protocol.ErrNotFound, Message: "unknown peer: " + peerID}
	}
	if p.Trust == TrustUntrusted {
		return p, &protocol.ProtocolError{Code: protocol.ErrPolicyDenied, Message: "peer is untrusted: " + peerID}
	}
	return p, nil
}

// CanRelay allows cross-hub message relay only for scoped_partner or trusted_peer.
func (m *Manager) CanRelay(peerID string) (Peer, *protocol.ProtocolError) {
	p, ok := m.GetPeer(peerID)
	if !ok {
		return Peer{}, &protocol.ProtocolError{Code: protocol.ErrNotFound, Message: "unknown peer: " + peerID}
	}
	if p.Trust != TrustScopedPartner && p.Trust != TrustTrustedPeer {
		return p, &protocol.ProtocolError{Code: protocol.ErrPolicyDenied, Message: "relay denied for trust policy '" + string(p.Trust) + "' on peer " + peerID}
	}
	return p, nil
}

func redactPeer(p Peer) Peer {
	if p.BearerToken != "" {
		p.BearerToken = "***"
	}
	return p
}
