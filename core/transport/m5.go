package transport

import (
	"crypto/subtle"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/itsjustayush/MACAW/core/identity"
	"github.com/itsjustayush/MACAW/core/protocol"
	"github.com/itsjustayush/MACAW/core/storage"
	"github.com/itsjustayush/MACAW/core/workgraph"
)

type persistedChannelCreate struct {
	ID        string `json:"id"`
	Topic     string `json:"topic"`
	ProjectID string `json:"project_id"`
	CreatedBy string `json:"created_by"`
}

type persistedChannelMember struct {
	Channel string `json:"channel"`
	AgentID string `json:"agent_id"`
}

type persistedChannelMsg struct {
	Channel  string            `json:"channel"`
	Envelope protocol.Envelope `json:"envelope"`
}

type persistedContextSync struct {
	SpaceID string                   `json:"space_id"`
	Records []protocol.ContextRecord `json:"records"`
}

type persistedConflictResolve struct {
	ConflictID string `json:"conflict_id"`
	ResolvedBy string `json:"resolved_by"`
	Note       string `json:"note"`
}

type persistedDedup struct {
	Sender         string `json:"sender"`
	IdempotencyKey string `json:"idempotency_key"`
	PayloadHash    string `json:"payload_hash"`
	MessageID      string `json:"message_id"`
}

type persistedTaskComplete struct {
	ContractID string `json:"contract_id"`
	Status     string `json:"status"`
}

func (s *Server) persist(kind storage.EventKind, data any) {
	if s.store == nil || s.replaying {
		return
	}
	_ = s.store.Append(kind, data)
}

func (s *Server) replayWAL() error {
	if s.store == nil {
		return nil
	}
	s.replaying = true
	defer func() { s.replaying = false }()
	return s.store.Replay(func(rec storage.Record) error {
		switch rec.Kind {
		case storage.EventChannelCreate:
			var d persistedChannelCreate
			if json.Unmarshal(rec.Data, &d) == nil {
				_, _ = s.channels.Create(d.ID, d.Topic, d.ProjectID, d.CreatedBy)
			}
		case storage.EventChannelJoin:
			var d persistedChannelMember
			if json.Unmarshal(rec.Data, &d) == nil {
				_, _ = s.channels.Join(d.Channel, d.AgentID)
			}
		case storage.EventChannelLeave:
			var d persistedChannelMember
			if json.Unmarshal(rec.Data, &d) == nil {
				s.channels.Leave(d.Channel, d.AgentID)
			}
		case storage.EventChannelMessage:
			var d persistedChannelMsg
			if json.Unmarshal(rec.Data, &d) == nil {
				s.channels.Append(d.Channel, d.Envelope)
			}
		case storage.EventAgentAnnounce:
			var card protocol.AgentCard
			if json.Unmarshal(rec.Data, &card) == nil {
				s.registry.Announce(card)
			}
		case storage.EventAgentWithdraw:
			var agentID string
			if json.Unmarshal(rec.Data, &agentID) == nil {
				s.registry.Withdraw(agentID)
			}
		case storage.EventContextSync:
			var d persistedContextSync
			if json.Unmarshal(rec.Data, &d) == nil {
				_, _ = s.ctxStore.Apply(d.SpaceID, d.Records)
			}
		case storage.EventTaskRequest:
			var c protocol.TaskContract
			if json.Unmarshal(rec.Data, &c) == nil {
				_ = s.tasks.Propose(c)
			}
		case storage.EventTaskUpdate:
			var tu protocol.TaskUpdatePayload
			if json.Unmarshal(rec.Data, &tu) == nil {
				_ = s.tasks.Transition(tu.ContractID, tu.FromState, tu.ToState)
			}
		case storage.EventTaskComplete:
			var tc persistedTaskComplete
			if json.Unmarshal(rec.Data, &tc) == nil {
				_ = s.tasks.Complete(tc.ContractID, tc.Status)
			}
		case storage.EventConflictResolve:
			var cr persistedConflictResolve
			if json.Unmarshal(rec.Data, &cr) == nil {
				if !s.tasks.ResolveConflict(cr.ConflictID, cr.ResolvedBy, cr.Note) {
					s.ctxStore.ResolveConflict(cr.ConflictID, cr.ResolvedBy, cr.Note)
				}
			}
		case storage.EventDedupRecord:
			var dd persistedDedup
			if json.Unmarshal(rec.Data, &dd) == nil {
				s.dedup.CheckAndRecord(dd.Sender, dd.IdempotencyKey, dd.PayloadHash, dd.MessageID)
			}
		case storage.EventTokenRegister:
			var tok protocol.CapabilityToken
			if json.Unmarshal(rec.Data, &tok) == nil {
				s.mu.Lock()
				s.tokens[tok.TokenID] = tok
				s.mu.Unlock()
			}
		}
		return nil
	})
}

func (s *Server) withHubAuth(next http.HandlerFunc) http.HandlerFunc {
	if s.cfg.HubToken == "" {
		return next
	}
	want := []byte(s.cfg.HubToken)
	return func(w http.ResponseWriter, r *http.Request) {
		var provided string
		auth := r.Header.Get("Authorization")
		if strings.HasPrefix(auth, "Bearer ") {
			provided = strings.TrimSpace(strings.TrimPrefix(auth, "Bearer "))
		}
		if provided == "" {
			provided = r.URL.Query().Get("token")
		}
		if len(provided) != len(want) || subtle.ConstantTimeCompare([]byte(provided), want) != 1 {
			writeJSON(w, http.StatusUnauthorized, protocol.ProtocolError{
				Code:    protocol.ErrIdentityInvalid,
				Message: "missing or invalid hub bearer token",
			})
			return
		}
		next(w, r)
	}
}

func (s *Server) handleGraph(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	projectID := r.URL.Query().Get("project_id")
	allConflicts := append(s.ctxStore.Conflicts(projectID), s.tasks.Conflicts(projectID)...)
	g := workgraph.Project(projectID, s.tasks.List(projectID), s.registry.Query(nil), allConflicts)
	writeJSON(w, http.StatusOK, g)
}

func (s *Server) handleConflictResolve(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	rest := strings.TrimPrefix(r.URL.Path, "/macaw/v0.1/conflicts/")
	parts := strings.Split(strings.Trim(rest, "/"), "/")
	if len(parts) != 2 || parts[1] != "resolve" || parts[0] == "" {
		http.NotFound(w, r)
		return
	}
	conflictID := parts[0]
	var req struct {
		ResolvedBy string `json:"resolved_by"`
		Note       string `json:"note"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 8192)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, protocol.ProtocolError{Code: protocol.ErrSchemaInvalid, Message: "invalid JSON body"})
		return
	}
	if req.ResolvedBy == "" {
		req.ResolvedBy = "owner.local/operator"
	}
	ok := s.tasks.ResolveConflict(conflictID, req.ResolvedBy, req.Note)
	if !ok {
		ok = s.ctxStore.ResolveConflict(conflictID, req.ResolvedBy, req.Note)
	}
	if !ok {
		writeJSON(w, http.StatusNotFound, protocol.ProtocolError{Code: protocol.ErrNotFound, Message: "conflict not found: " + conflictID})
		return
	}
	s.persist(storage.EventConflictResolve, persistedConflictResolve{
		ConflictID: conflictID,
		ResolvedBy: req.ResolvedBy,
		Note:       req.Note,
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"status":      "resolved",
		"conflict_id": conflictID,
		"resolved_by": req.ResolvedBy,
		"note":        req.Note,
	})
}

func (s *Server) handleTokens(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		s.mu.RLock()
		out := make([]protocol.CapabilityToken, 0, len(s.tokens))
		for _, tok := range s.tokens {
			out = append(out, tok)
		}
		s.mu.RUnlock()
		writeJSON(w, http.StatusOK, map[string]any{"tokens": out})
	case http.MethodPost:
		raw, err := io.ReadAll(io.LimitReader(r.Body, 16384))
		if err != nil {
			writeJSON(w, http.StatusBadRequest, protocol.ProtocolError{Code: protocol.ErrSchemaInvalid, Message: "failed to read token"})
			return
		}
		var tok protocol.CapabilityToken
		if err := json.Unmarshal(raw, &tok); err != nil || tok.TokenType != "macaw.capability" || tok.TokenID == "" {
			writeJSON(w, http.StatusBadRequest, protocol.ProtocolError{Code: protocol.ErrSchemaInvalid, Message: "invalid capability token"})
			return
		}
		if tok.Signature == nil {
			writeJSON(w, http.StatusUnauthorized, protocol.ProtocolError{Code: protocol.ErrSignatureInvalid, Message: "capability token must be signed"})
			return
		}
		s.mu.RLock()
		pub, ok := s.cfg.TrustedOwners[tok.Signature.KeyID]
		if !ok {
			pub, ok = s.trustedInsts[tok.Signature.KeyID]
		}
		s.mu.RUnlock()
		if !ok {
			writeJSON(w, http.StatusForbidden, protocol.ProtocolError{Code: protocol.ErrPolicyDenied, Message: "untrusted capability token issuer"})
			return
		}
		if !identity.VerifyRawObject(protocol.DomainCapability, raw, tok.Signature, pub) {
			writeJSON(w, http.StatusUnauthorized, protocol.ProtocolError{Code: protocol.ErrSignatureInvalid, Message: "capability token signature invalid"})
			return
		}
		if tok.ParentTokenID != nil && *tok.ParentTokenID != "" {
			s.mu.RLock()
			parent, hasParent := s.tokens[*tok.ParentTokenID]
			s.mu.RUnlock()
			if !hasParent {
				writeJSON(w, http.StatusForbidden, protocol.ProtocolError{Code: protocol.ErrPermissionDenied, Message: "unknown parent_token_id"})
				return
			}
			if pe := identity.VerifyCapabilityAttenuation(&parent, &tok); pe != nil {
				writeJSON(w, http.StatusForbidden, pe)
				return
			}
		}
		s.mu.Lock()
		s.tokens[tok.TokenID] = tok
		s.mu.Unlock()
		s.persist(storage.EventTokenRegister, tok)
		writeJSON(w, http.StatusCreated, map[string]any{"status": "ok", "token_id": tok.TokenID})
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Server) checkCapability(env *protocol.Envelope, requiredScope string, projectID string) *protocol.ProtocolError {
	if !s.cfg.EnforceCapabilities {
		return nil
	}
	if env.CapabilityTokenRef == nil || *env.CapabilityTokenRef == "" {
		return &protocol.ProtocolError{Code: protocol.ErrPermissionDenied, Message: "capability_token_ref required for scope: " + requiredScope}
	}
	s.mu.RLock()
	tok, ok := s.tokens[*env.CapabilityTokenRef]
	s.mu.RUnlock()
	if !ok {
		return &protocol.ProtocolError{Code: protocol.ErrPermissionDenied, Message: "unknown capability token: " + *env.CapabilityTokenRef}
	}
	if tok.SubjectAgent != env.Sender {
		return &protocol.ProtocolError{Code: protocol.ErrPermissionDenied, Message: "capability token subject mismatch"}
	}
	if projectID != "" && tok.ProjectID != projectID {
		return &protocol.ProtocolError{Code: protocol.ErrPermissionDenied, Message: "capability token project scope mismatch"}
	}
	if exp, err := time.Parse(time.RFC3339Nano, tok.ExpiresAt); err == nil && s.nowFn().After(exp) {
		return &protocol.ProtocolError{Code: protocol.ErrPermissionDenied, Message: "capability token expired"}
	}
	for _, p := range tok.Permissions {
		if p == "*" || p == requiredScope {
			return nil
		}
		if strings.HasSuffix(p, ".*") && strings.HasPrefix(requiredScope, strings.TrimSuffix(p, "*")) {
			return nil
		}
	}
	return &protocol.ProtocolError{Code: protocol.ErrPermissionDenied, Message: "token lacks required scope: " + requiredScope}
}
