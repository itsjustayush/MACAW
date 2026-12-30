package transport

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"time"

	"github.com/itsjustayush/MACAW/core/federation"
	"github.com/itsjustayush/MACAW/core/identity"
	"github.com/itsjustayush/MACAW/core/protocol"
)

func (s *Server) handleFederationPeers(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, map[string]any{
			"peers": s.federation.ListPeers(),
		})
	case http.MethodPost:
		var peer federation.Peer
		if err := json.NewDecoder(io.LimitReader(r.Body, 16384)).Decode(&peer); err != nil {
			writeJSON(w, http.StatusBadRequest, protocol.ProtocolError{Code: protocol.ErrSchemaInvalid, Message: "invalid JSON body"})
			return
		}
		saved, pe := s.federation.AddPeer(peer)
		if pe != nil {
			writeJSON(w, http.StatusBadRequest, pe)
			return
		}
		writeJSON(w, http.StatusCreated, saved)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// handleFederationDirectory exports ONLY visibility=="federated" Agent Cards.
func (s *Server) handleFederationDirectory(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	all := s.registry.Query(nil)
	exported := make([]protocol.AgentCard, 0)
	for _, card := range all {
		if card.Visibility == "federated" {
			exported = append(exported, card)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"hub_agent_id": s.cfg.AgentID,
		"cards":        exported,
	})
}

// handleFederationSync pulls federated Agent Cards from trusted peers, verifies signatures, and indexes them.
func (s *Server) handleFederationSync(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		PeerID string `json:"peer_id"`
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req)

	var targets []string
	if req.PeerID != "" {
		if _, pe := s.federation.CanSyncDiscovery(req.PeerID); pe != nil {
			status := http.StatusForbidden
			if pe.Code == protocol.ErrNotFound {
				status = http.StatusNotFound
			}
			writeJSON(w, status, pe)
			return
		}
		targets = []string{req.PeerID}
	} else {
		for _, p := range s.federation.ListPeers() {
			if p.Trust != federation.TrustUntrusted {
				targets = append(targets, p.PeerID)
			}
		}
	}

	cli := &http.Client{Timeout: 5 * time.Second}
	imported := 0
	errorsByPeer := map[string]string{}
	for _, pid := range targets {
		peer, _ := s.federation.GetPeer(pid)
		httpReq, err := http.NewRequest(http.MethodGet, peer.BaseURL+"/macaw/v0.1/federation/directory", nil)
		if err != nil {
			errorsByPeer[pid] = err.Error()
			continue
		}
		if peer.BearerToken != "" {
			httpReq.Header.Set("Authorization", "Bearer "+peer.BearerToken)
		}
		resp, err := cli.Do(httpReq)
		if err != nil {
			errorsByPeer[pid] = protocol.ErrTransportUnavailable + ": " + err.Error()
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		resp.Body.Close()
		if resp.StatusCode >= 400 {
			errorsByPeer[pid] = "HTTP " + http.StatusText(resp.StatusCode)
			continue
		}
		var dir struct {
			Cards []json.RawMessage `json:"cards"`
		}
		if err := json.Unmarshal(body, &dir); err != nil {
			errorsByPeer[pid] = "invalid directory payload"
			continue
		}
		for _, rawCard := range dir.Cards {
			var card protocol.AgentCard
			if err := json.Unmarshal(rawCard, &card); err != nil || card.Visibility != "federated" || card.Signature == nil {
				continue
			}
			// Verify card signature against pinned peer owner key or trusted owner keys.
			pub, ok := s.federation.GetPeerPublicKey(card.Signature.KeyID)
			if !ok {
				s.mu.RLock()
				pub, ok = s.cfg.TrustedOwners[card.Signature.KeyID]
				s.mu.RUnlock()
			}
			if !ok || !identity.VerifyRawObject(protocol.DomainAgentCard, rawCard, card.Signature, pub) {
				continue
			}
			s.registry.Announce(card)
			s.federation.RecordRemoteCard(card.AgentID, pid)
			imported++
		}
		s.federation.MarkSynced(pid)
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"status":   "ok",
		"imported": imported,
		"synced":   targets,
		"errors":   errorsByPeer,
	})
}

// handleFederationRelay forwards a signed envelope byte-for-byte unmodified to a remote peer hub.
func (s *Server) handleFederationRelay(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		PeerID   string          `json:"peer_id"`
		Envelope json.RawMessage `json:"envelope"`
	}
	rawBody, err := io.ReadAll(io.LimitReader(r.Body, s.cfg.MaxFrameBytes+4096))
	if err != nil || json.Unmarshal(rawBody, &req) != nil || len(req.Envelope) == 0 {
		writeJSON(w, http.StatusBadRequest, protocol.ProtocolError{Code: protocol.ErrSchemaInvalid, Message: "envelope required"})
		return
	}
	var env protocol.Envelope
	if err := json.Unmarshal(req.Envelope, &env); err != nil {
		writeJSON(w, http.StatusBadRequest, protocol.ProtocolError{Code: protocol.ErrSchemaInvalid, Message: "invalid envelope JSON"})
		return
	}
	peerID := req.PeerID
	if peerID == "" {
		if origin, ok := s.federation.OriginForAgent(env.Recipient); ok {
			peerID = origin
		}
	}
	peer, pe := s.federation.CanRelay(peerID)
	if pe != nil {
		status := http.StatusForbidden
		if pe.Code == protocol.ErrNotFound {
			status = http.StatusNotFound
		}
		writeJSON(w, status, pe)
		return
	}

	// Preserve exact signed envelope bytes — never mutate or re-sign on relay!
	fwdReq, err := http.NewRequest(http.MethodPost, peer.BaseURL+"/macaw/v0.1/federation/receive", bytes.NewReader(req.Envelope))
	if err != nil {
		writeJSON(w, http.StatusBadGateway, protocol.ProtocolError{Code: protocol.ErrTransportUnavailable, Message: err.Error(), Retryable: true})
		return
	}
	fwdReq.Header.Set("Content-Type", "application/json")
	fwdReq.Header.Set("X-Macaw-Relay-From", s.cfg.AgentID)
	if peer.BearerToken != "" {
		fwdReq.Header.Set("Authorization", "Bearer "+peer.BearerToken)
	}

	cli := &http.Client{Timeout: 5 * time.Second}
	resp, err := cli.Do(fwdReq)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, protocol.ProtocolError{
			Code:      protocol.ErrTransportUnavailable,
			Message:   "remote peer unreachable: " + err.Error(),
			Retryable: true,
		})
		return
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, s.cfg.MaxFrameBytes))
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(respBody)
}

// handleFederationReceive accepts a relayed envelope from a peer hub, preserving its original signature.
func (s *Server) handleFederationReceive(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, s.cfg.MaxFrameBytes+1))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, protocol.ProtocolError{Code: protocol.ErrSchemaInvalid, Message: "failed to read body"})
		return
	}
	respEnv, pe := s.ProcessRawEnvelope(raw, nil)
	if pe != nil {
		status := http.StatusBadRequest
		switch pe.Code {
		case protocol.ErrSignatureInvalid, protocol.ErrIdentityInvalid:
			status = http.StatusUnauthorized
		case protocol.ErrPermissionDenied, protocol.ErrPolicyDenied:
			status = http.StatusForbidden
		case protocol.ErrReplayDetected, protocol.ErrConflictDetected, protocol.ErrInvalidTransition:
			status = http.StatusConflict
		}
		writeJSON(w, status, respEnv)
		return
	}
	writeJSON(w, http.StatusOK, respEnv)
}
