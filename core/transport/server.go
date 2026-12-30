package transport

import (
	"crypto/ed25519"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/itsjustayush/MACAW/core/channels"
	"github.com/itsjustayush/MACAW/core/collaboration"
	contextstore "github.com/itsjustayush/MACAW/core/context"
	"github.com/itsjustayush/MACAW/core/federation"
	"github.com/itsjustayush/MACAW/core/identity"
	"github.com/itsjustayush/MACAW/core/messaging"
	"github.com/itsjustayush/MACAW/core/protocol"
	"github.com/itsjustayush/MACAW/core/registry"
	"github.com/itsjustayush/MACAW/core/storage"
)

// Config configures a MACAW v0.1 reference Server.
type Config struct {
	AgentID             string
	InstanceID          string
	OwnerID             string
	OwnerKey            *identity.KeyPair
	InstanceKey         *identity.KeyPair
	DelegationCert      *protocol.DelegationCert
	TrustedOwners       map[string]ed25519.PublicKey // owner_key_id -> pubkey
	MaxFrameBytes       int64
	RequireAuth         bool
	HubToken            string
	EnforceCapabilities bool
	Store               storage.Store
	NowFn               func() time.Time
}

// Server implements the MACAW v0.1 HTTP + WebSocket reference runtime.
type Server struct {
	cfg        Config
	registry   *registry.Registry
	dedup      *messaging.Deduplicator
	ctxStore   *contextstore.Store
	tasks      *collaboration.Tracker
	channels   *channels.Broker
	federation *federation.Manager
	store      storage.Store
	replaying  bool
	nowFn      func() time.Time

	mu           sync.RWMutex
	trustedInsts map[string]ed25519.PublicKey // instance_key_id -> pubkey
	tokens       map[string]protocol.CapabilityToken
	inboxes      map[string][]protocol.Envelope
	wsClients    map[string]*WebSocketConn // agent_id -> active conn
}

// NewServer creates a new MACAW v0.1 Server (replaying any persisted WAL records automatically).
func NewServer(cfg Config) *Server {
	if cfg.MaxFrameBytes <= 0 {
		cfg.MaxFrameBytes = protocol.DefaultMaxFrameBytes
	}
	if cfg.TrustedOwners == nil {
		cfg.TrustedOwners = make(map[string]ed25519.PublicKey)
	}
	if cfg.OwnerKey != nil {
		cfg.TrustedOwners[cfg.OwnerKey.KeyID] = cfg.OwnerKey.PublicKey
	}
	nowFn := cfg.NowFn
	if nowFn == nil {
		nowFn = time.Now
	}
	s := &Server{
		cfg:          cfg,
		registry:     registry.New(),
		dedup:        messaging.NewDeduplicator(protocol.DefaultDedupWindow),
		ctxStore:     contextstore.New(),
		tasks:        collaboration.New(),
		channels:     channels.New(),
		federation:   federation.New(),
		store:        cfg.Store,
		nowFn:        nowFn,
		trustedInsts: make(map[string]ed25519.PublicKey),
		tokens:       make(map[string]protocol.CapabilityToken),
		inboxes:      make(map[string][]protocol.Envelope),
		wsClients:    make(map[string]*WebSocketConn),
	}
	_ = s.replayWAL()
	return s
}

// Registry returns the server's underlying Agent Registry.
func (s *Server) Registry() *registry.Registry {
	return s.registry
}

// ContextStore returns the server's Shared Context Spaces store.
func (s *Server) ContextStore() *contextstore.Store {
	return s.ctxStore
}

// Tasks returns the server's collaboration TaskContract tracker.
func (s *Server) Tasks() *collaboration.Tracker {
	return s.tasks
}

// Channels returns the server's A2A channel Broker.
func (s *Server) Channels() *channels.Broker {
	return s.channels
}

// Federation returns the server's Federation Manager.
func (s *Server) Federation() *federation.Manager {
	return s.federation
}

// RegisterTrustedInstance adds an Instance Ed25519 key explicitly (e.g., pre-shared/test fixtures).
func (s *Server) RegisterTrustedInstance(keyID string, pub ed25519.PublicKey) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.trustedInsts[keyID] = pub
}

// Handler returns the HTTP mux serving MACAW v0.1 endpoints.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	// /health stays open as a liveness probe.
	mux.HandleFunc("/macaw/v0.1/health", s.handleHealth)
	mux.HandleFunc("/macaw/v0.1/agents", s.withHubAuth(s.handleAgents))
	mux.HandleFunc("/macaw/v0.1/inbox", s.withHubAuth(s.handleInbox))
	mux.HandleFunc("/macaw/v0.1/context", s.withHubAuth(s.handleContext))
	mux.HandleFunc("/macaw/v0.1/tasks", s.withHubAuth(s.handleTasks))
	mux.HandleFunc("/macaw/v0.1/conflicts", s.withHubAuth(s.handleConflicts))
	mux.HandleFunc("/macaw/v0.1/conflicts/", s.withHubAuth(s.handleConflictResolve))
	mux.HandleFunc("/macaw/v0.1/graph", s.withHubAuth(s.handleGraph))
	mux.HandleFunc("/macaw/v0.1/tokens", s.withHubAuth(s.handleTokens))
	mux.HandleFunc("/macaw/v0.1/channels", s.withHubAuth(s.handleChannels))
	mux.HandleFunc("/macaw/v0.1/channels/", s.withHubAuth(s.handleChannelSubroute))
	mux.HandleFunc("/macaw/v0.1/federation/peers", s.withHubAuth(s.handleFederationPeers))
	mux.HandleFunc("/macaw/v0.1/federation/directory", s.withHubAuth(s.handleFederationDirectory))
	mux.HandleFunc("/macaw/v0.1/federation/sync", s.withHubAuth(s.handleFederationSync))
	mux.HandleFunc("/macaw/v0.1/federation/relay", s.withHubAuth(s.handleFederationRelay))
	mux.HandleFunc("/macaw/v0.1/federation/receive", s.withHubAuth(s.handleFederationReceive))
	mux.HandleFunc("/macaw/v0.1/messages", s.withHubAuth(s.handleMessages))
	mux.HandleFunc("/macaw/v0.1/ws", s.withHubAuth(s.handleWS))
	return mux
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":      "ok",
		"protocol":    protocol.ProtocolName,
		"version":     protocol.ProtocolVersion,
		"agent_id":    s.cfg.AgentID,
		"instance_id": s.cfg.InstanceID,
		"key_id":      s.cfg.InstanceKey.KeyID,
		"agents":      len(s.registry.Query(nil)),
	})
}

func (s *Server) handleAgents(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	q := &protocol.AgentDiscoverQuery{
		ProtocolVersion: r.URL.Query().Get("version"),
		Status:          r.URL.Query().Get("status"),
	}
	if capParam := r.URL.Query().Get("capability"); capParam != "" {
		q.CapabilitiesAll = []string{capParam}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"results": s.registry.Query(q),
	})
}

func (s *Server) handleInbox(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	agentID := r.URL.Query().Get("agent_id")
	if agentID == "" {
		writeJSON(w, http.StatusBadRequest, protocol.ProtocolError{Code: protocol.ErrSchemaInvalid, Message: "missing agent_id"})
		return
	}
	s.mu.Lock()
	msgs := s.inboxes[agentID]
	delete(s.inboxes, agentID)
	s.mu.Unlock()
	if msgs == nil {
		msgs = []protocol.Envelope{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"messages": msgs})
}

func (s *Server) handleContext(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	spaceID := r.URL.Query().Get("space_id")
	if spaceID == "" {
		writeJSON(w, http.StatusBadRequest, protocol.ProtocolError{Code: protocol.ErrSchemaInvalid, Message: "missing space_id"})
		return
	}
	mode := r.URL.Query().Get("mode")
	if mode == "delta" {
		since := r.URL.Query().Get("since_cursor")
		writeJSON(w, http.StatusOK, s.ctxStore.Delta(spaceID, since))
		return
	}
	writeJSON(w, http.StatusOK, s.ctxStore.Snapshot(spaceID))
}

func (s *Server) handleTasks(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"tasks": s.tasks.List(r.URL.Query().Get("project_id")),
	})
}

func (s *Server) handleConflicts(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	scope := r.URL.Query().Get("scope_id")
	all := append(s.ctxStore.Conflicts(scope), s.tasks.Conflicts(scope)...)
	writeJSON(w, http.StatusOK, map[string]any{
		"conflicts": all,
	})
}

func (s *Server) handleChannels(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, map[string]any{
			"channels": s.channels.List(),
		})
	case http.MethodPost:
		var req struct {
			ID        string `json:"id"`
			Topic     string `json:"topic"`
			ProjectID string `json:"project_id"`
			CreatedBy string `json:"created_by"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 16384)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, protocol.ProtocolError{Code: protocol.ErrSchemaInvalid, Message: "invalid JSON body"})
			return
		}
		info, pe := s.channels.Create(req.ID, req.Topic, req.ProjectID, req.CreatedBy)
		if pe != nil {
			writeJSON(w, http.StatusBadRequest, pe)
			return
		}
		s.persist(storage.EventChannelCreate, persistedChannelCreate{
			ID: info.ID, Topic: info.Topic, ProjectID: info.ProjectID, CreatedBy: info.CreatedBy,
		})
		writeJSON(w, http.StatusCreated, info)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleChannelSubroute(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/macaw/v0.1/channels/")
	parts := strings.Split(strings.Trim(rest, "/"), "/")
	if len(parts) == 0 || parts[0] == "" {
		http.Error(w, "missing channel id", http.StatusBadRequest)
		return
	}
	chID := parts[0]
	if len(parts) == 1 {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		info, ok := s.channels.Info(chID)
		if !ok {
			writeJSON(w, http.StatusNotFound, protocol.ProtocolError{Code: protocol.ErrNotFound, Message: "channel not found: " + chID})
			return
		}
		writeJSON(w, http.StatusOK, info)
		return
	}
	switch parts[1] {
	case "messages":
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		since, _ := strconv.ParseInt(r.URL.Query().Get("since"), 10, 64)
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		msgs, ok := s.channels.Messages(chID, since, limit)
		if !ok {
			writeJSON(w, http.StatusNotFound, protocol.ProtocolError{Code: protocol.ErrNotFound, Message: "channel not found: " + chID})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"channel":  channels.NormalizeID(chID),
			"messages": msgs,
		})
	case "join":
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var req struct {
			AgentID string `json:"agent_id"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil || req.AgentID == "" {
			writeJSON(w, http.StatusBadRequest, protocol.ProtocolError{Code: protocol.ErrSchemaInvalid, Message: "agent_id required"})
			return
		}
		info, err := s.channels.Join(chID, req.AgentID)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, protocol.ProtocolError{Code: protocol.ErrSchemaInvalid, Message: err.Error()})
			return
		}
		s.persist(storage.EventChannelJoin, persistedChannelMember{Channel: chID, AgentID: req.AgentID})
		writeJSON(w, http.StatusOK, info)
	default:
		http.NotFound(w, r)
	}
}

func (s *Server) handleMessages(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, s.cfg.MaxFrameBytes+1))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, protocol.ProtocolError{Code: protocol.ErrSchemaInvalid, Message: "failed to read body"})
		return
	}
	if int64(len(raw)) > s.cfg.MaxFrameBytes {
		writeJSON(w, http.StatusRequestEntityTooLarge, protocol.ProtocolError{Code: protocol.ErrSchemaInvalid, Message: "envelope exceeds max_frame_bytes"})
		return
	}
	respEnv, perr := s.ProcessRawEnvelope(raw, nil)
	if perr != nil {
		status := http.StatusBadRequest
		switch perr.Code {
		case protocol.ErrSignatureInvalid, protocol.ErrIdentityInvalid:
			status = http.StatusUnauthorized
		case protocol.ErrPermissionDenied, protocol.ErrPolicyDenied:
			status = http.StatusForbidden
		case protocol.ErrReplayDetected, protocol.ErrConflictDetected, protocol.ErrInvalidTransition:
			status = http.StatusConflict
		case protocol.ErrUnsupportedVersion:
			status = http.StatusUnprocessableEntity
		}
		writeJSON(w, status, respEnv)
		return
	}
	writeJSON(w, http.StatusOK, respEnv)
}

func (s *Server) handleWS(w http.ResponseWriter, r *http.Request) {
	ws, err := UpgradeWebSocket(w, r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	defer func() { _ = ws.Close() }()

	var boundAgent string
	defer func() {
		if boundAgent != "" {
			s.mu.Lock()
			if s.wsClients[boundAgent] == ws {
				delete(s.wsClients, boundAgent)
			}
			s.mu.Unlock()
		}
	}()

	for {
		raw, err := ws.ReadText(s.cfg.MaxFrameBytes)
		if err != nil {
			return
		}
		var peek protocol.Envelope
		_ = json.Unmarshal(raw, &peek)

		if boundAgent == "" && peek.Type != "handshake.hello" {
			errEnv := s.makeErrorEnvelope(peek.Sender, peek.ConversationID, peek.MessageID, protocol.ErrPolicyDenied, "handshake.hello required before application traffic", false)
			if b, err := json.Marshal(errEnv); err == nil {
				_ = ws.WriteText(b)
			}
			continue
		}

		respEnv, perr := s.ProcessRawEnvelope(raw, &boundAgent)
		if b, err := json.Marshal(respEnv); err == nil {
			_ = ws.WriteText(b)
		}
		if perr == nil && peek.Type == "handshake.hello" && boundAgent != "" {
			s.mu.Lock()
			s.wsClients[boundAgent] = ws
			// Flush queued inbox messages upon reconnect.
			queued := s.inboxes[boundAgent]
			delete(s.inboxes, boundAgent)
			s.mu.Unlock()
			for _, qmsg := range queued {
				if qb, err := json.Marshal(qmsg); err == nil {
					_ = ws.WriteText(qb)
				}
			}
		}
	}
}

// ProcessRawEnvelope validates, verifies, deduplicates, and routes a raw MACAW v0.1 JSON envelope.
func (s *Server) ProcessRawEnvelope(raw []byte, bindAgentOut *string) (protocol.Envelope, *protocol.ProtocolError) {
	var env protocol.Envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		pe := &protocol.ProtocolError{Code: protocol.ErrSchemaInvalid, Message: "invalid JSON envelope"}
		return s.makeErrorEnvelope("", "conv_err", "", pe.Code, pe.Message, false), pe
	}
	if pe := protocol.ValidateEnvelopeStructure(&env); pe != nil {
		return s.makeErrorEnvelope(env.Sender, env.ConversationID, env.MessageID, pe.Code, pe.Message, false), pe
	}

	// Freshness / expiration check.
	now := s.nowFn()
	if env.ExpiresAt != "" {
		if exp, err := time.Parse(time.RFC3339Nano, env.ExpiresAt); err == nil {
			if now.After(exp.Add(protocol.DefaultClockSkew)) {
				pe := &protocol.ProtocolError{Code: protocol.ErrReplayDetected, Message: "envelope expired"}
				return s.makeErrorEnvelope(env.Sender, env.ConversationID, env.MessageID, pe.Code, pe.Message, false), pe
			}
		}
	}

	// For handshake.hello, verify embedded DelegationCert first and register instance key.
	if env.Type == "handshake.hello" {
		return s.handleHandshakeHello(raw, &env, now, bindAgentOut)
	}

	// Verify envelope signature when required or present.
	if s.cfg.RequireAuth || env.Signature != nil {
		if env.Signature == nil {
			pe := &protocol.ProtocolError{Code: protocol.ErrSignatureInvalid, Message: "missing envelope signature"}
			return s.makeErrorEnvelope(env.Sender, env.ConversationID, env.MessageID, pe.Code, pe.Message, false), pe
		}
		s.mu.RLock()
		pub, ok := s.trustedInsts[env.Signature.KeyID]
		s.mu.RUnlock()
		if !ok {
			pe := &protocol.ProtocolError{Code: protocol.ErrIdentityInvalid, Message: "unknown sender instance key_id; complete handshake first"}
			return s.makeErrorEnvelope(env.Sender, env.ConversationID, env.MessageID, pe.Code, pe.Message, false), pe
		}
		if !identity.VerifyRawObject(protocol.DomainEnvelope, raw, env.Signature, pub) {
			pe := &protocol.ProtocolError{Code: protocol.ErrSignatureInvalid, Message: "envelope signature verification failed"}
			return s.makeErrorEnvelope(env.Sender, env.ConversationID, env.MessageID, pe.Code, pe.Message, false), pe
		}
	}

	// Idempotency deduplication & replay detection.
	canonPayload, err := identity.CanonicalizeJSON(env.Payload)
	if err != nil {
		pe := &protocol.ProtocolError{Code: protocol.ErrSchemaInvalid, Message: "invalid payload JSON"}
		return s.makeErrorEnvelope(env.Sender, env.ConversationID, env.MessageID, pe.Code, pe.Message, false), pe
	}
	payloadHash := identity.SHA256Prefixed(canonPayload)
	dedupRes, origID := s.dedup.CheckAndRecord(env.Sender, env.IdempotencyKey, payloadHash, env.MessageID)
	if dedupRes == messaging.ResultReplayTampered {
		pe := &protocol.ProtocolError{Code: protocol.ErrReplayDetected, Message: "idempotency_key reused with different payload hash"}
		return s.makeErrorEnvelope(env.Sender, env.ConversationID, env.MessageID, pe.Code, pe.Message, false), pe
	}
	if dedupRes == messaging.ResultDuplicate {
		return s.makeResponseEnvelope(env.Sender, env.ConversationID, env.MessageID, map[string]any{
			"status":           "ok",
			"duplicate":        true,
			"original_message": origID,
		}), nil
	}
	s.persist(storage.EventDedupRecord, persistedDedup{
		Sender: env.Sender, IdempotencyKey: env.IdempotencyKey, PayloadHash: payloadHash, MessageID: env.MessageID,
	})

	// Dispatch by type.
	switch env.Type {
	case "agent.discover":
		return s.handleAgentDiscover(&env)
	case "request":
		var rq struct {
			Action string          `json:"action"`
			Params json.RawMessage `json:"params"`
		}
		if err := json.Unmarshal(env.Payload, &rq); err == nil {
			switch rq.Action {
			case "channel.join":
				var p struct {
					Channel string `json:"channel"`
				}
				if err := json.Unmarshal(rq.Params, &p); err != nil || p.Channel == "" {
					pe := &protocol.ProtocolError{Code: protocol.ErrSchemaInvalid, Message: "channel param required"}
					return s.makeErrorEnvelope(env.Sender, env.ConversationID, env.MessageID, pe.Code, pe.Message, false), pe
				}
				info, err := s.channels.Join(p.Channel, env.Sender)
				if err != nil {
					pe := &protocol.ProtocolError{Code: protocol.ErrSchemaInvalid, Message: err.Error()}
					return s.makeErrorEnvelope(env.Sender, env.ConversationID, env.MessageID, pe.Code, pe.Message, false), pe
				}
				s.persist(storage.EventChannelJoin, persistedChannelMember{Channel: p.Channel, AgentID: env.Sender})
				return s.makeResponseEnvelope(env.Sender, env.ConversationID, env.MessageID, map[string]any{
					"status":  "ok",
					"action":  "channel.join",
					"channel": info,
				}), nil
			case "channel.leave":
				var p struct {
					Channel string `json:"channel"`
				}
				_ = json.Unmarshal(rq.Params, &p)
				if p.Channel != "" {
					s.channels.Leave(p.Channel, env.Sender)
					s.persist(storage.EventChannelLeave, persistedChannelMember{Channel: p.Channel, AgentID: env.Sender})
				}
				return s.makeResponseEnvelope(env.Sender, env.ConversationID, env.MessageID, map[string]any{
					"status":  "ok",
					"action":  "channel.leave",
					"channel": channels.NormalizeID(p.Channel),
				}), nil
			}
		}
	case "context.sync":
		proj := ""
		if env.ProjectID != nil {
			proj = *env.ProjectID
		}
		if pe := s.checkCapability(&env, "context.write", proj); pe != nil {
			return s.makeErrorEnvelope(env.Sender, env.ConversationID, env.MessageID, pe.Code, pe.Message, false), pe
		}
		var cp protocol.ContextSyncPayload
		if err := json.Unmarshal(env.Payload, &cp); err != nil {
			pe := &protocol.ProtocolError{Code: protocol.ErrSchemaInvalid, Message: "invalid context.sync payload"}
			return s.makeErrorEnvelope(env.Sender, env.ConversationID, env.MessageID, pe.Code, pe.Message, false), pe
		}
		applyRes, pe := s.ctxStore.Apply(cp.SpaceID, cp.Records)
		if pe != nil {
			return s.makeErrorEnvelope(env.Sender, env.ConversationID, env.MessageID, pe.Code, pe.Message, false), pe
		}
		s.persist(storage.EventContextSync, persistedContextSync{SpaceID: cp.SpaceID, Records: cp.Records})
		deliveredLive := s.deliverEnvelope(env)
		return s.makeResponseEnvelope(env.Sender, env.ConversationID, env.MessageID, map[string]any{
			"status":         "ok",
			"space_id":       cp.SpaceID,
			"cursor":         applyRes.Cursor,
			"applied":        applyRes.Applied,
			"skipped":        applyRes.Skipped,
			"conflicts":      applyRes.Conflicts,
			"delivered_live": deliveredLive,
		}), nil
	case "task.request":
		var tr protocol.TaskRequestPayload
		if err := json.Unmarshal(env.Payload, &tr); err != nil {
			pe := &protocol.ProtocolError{Code: protocol.ErrSchemaInvalid, Message: "invalid task.request payload"}
			return s.makeErrorEnvelope(env.Sender, env.ConversationID, env.MessageID, pe.Code, pe.Message, false), pe
		}
		if pe := s.checkCapability(&env, "task.delegate", tr.Contract.ProjectID); pe != nil {
			return s.makeErrorEnvelope(env.Sender, env.ConversationID, env.MessageID, pe.Code, pe.Message, false), pe
		}
		if pe := s.tasks.Propose(tr.Contract); pe != nil {
			return s.makeErrorEnvelope(env.Sender, env.ConversationID, env.MessageID, pe.Code, pe.Message, false), pe
		}
		s.persist(storage.EventTaskRequest, tr.Contract)
	case "task.update":
		var tu protocol.TaskUpdatePayload
		if err := json.Unmarshal(env.Payload, &tu); err != nil || tu.ContractID == "" {
			pe := &protocol.ProtocolError{Code: protocol.ErrSchemaInvalid, Message: "invalid task.update payload"}
			return s.makeErrorEnvelope(env.Sender, env.ConversationID, env.MessageID, pe.Code, pe.Message, false), pe
		}
		proj := ""
		if env.ProjectID != nil {
			proj = *env.ProjectID
		}
		if pe := s.checkCapability(&env, "task.receive", proj); pe != nil {
			return s.makeErrorEnvelope(env.Sender, env.ConversationID, env.MessageID, pe.Code, pe.Message, false), pe
		}
		if pe := s.tasks.Transition(tu.ContractID, tu.FromState, tu.ToState); pe != nil {
			return s.makeErrorEnvelope(env.Sender, env.ConversationID, env.MessageID, pe.Code, pe.Message, false), pe
		}
		s.persist(storage.EventTaskUpdate, tu)
	case "task.complete":
		var tc protocol.TaskCompletePayload
		if err := json.Unmarshal(env.Payload, &tc); err != nil || tc.ContractID == "" {
			pe := &protocol.ProtocolError{Code: protocol.ErrSchemaInvalid, Message: "invalid task.complete payload"}
			return s.makeErrorEnvelope(env.Sender, env.ConversationID, env.MessageID, pe.Code, pe.Message, false), pe
		}
		proj := ""
		if env.ProjectID != nil {
			proj = *env.ProjectID
		}
		if pe := s.checkCapability(&env, "task.receive", proj); pe != nil {
			return s.makeErrorEnvelope(env.Sender, env.ConversationID, env.MessageID, pe.Code, pe.Message, false), pe
		}
		if pe := s.tasks.Complete(tc.ContractID, tc.Status); pe != nil {
			return s.makeErrorEnvelope(env.Sender, env.ConversationID, env.MessageID, pe.Code, pe.Message, false), pe
		}
		s.persist(storage.EventTaskComplete, persistedTaskComplete{ContractID: tc.ContractID, Status: tc.Status})
	}

	// Route envelope to live WebSocket subscriber and/or persistent inbox.
	deliveredLive := s.deliverEnvelope(env)
	return s.makeResponseEnvelope(env.Sender, env.ConversationID, env.MessageID, map[string]any{
		"status":         "ok",
		"message_id":     env.MessageID,
		"delivered_live": deliveredLive,
		"payload_hash":   payloadHash,
	}), nil
}

func (s *Server) handleHandshakeHello(raw []byte, env *protocol.Envelope, now time.Time, bindAgentOut *string) (protocol.Envelope, *protocol.ProtocolError) {
	var hp protocol.HandshakePayload
	if err := json.Unmarshal(env.Payload, &hp); err != nil || hp.Phase != "hello" {
		pe := &protocol.ProtocolError{Code: protocol.ErrSchemaInvalid, Message: "invalid handshake.hello payload"}
		return s.makeHandshakeReject(env, pe), pe
	}
	supportsV01 := false
	for _, v := range hp.SupportedVersions {
		if v == protocol.ProtocolVersion {
			supportsV01 = true
			break
		}
	}
	if !supportsV01 {
		pe := &protocol.ProtocolError{Code: protocol.ErrUnsupportedVersion, Message: "no mutually supported protocol version"}
		return s.makeHandshakeReject(env, pe), pe
	}
	supportsJSON := false
	for _, e := range hp.Encodings {
		if e == "json" {
			supportsJSON = true
			break
		}
	}
	if !supportsJSON {
		pe := &protocol.ProtocolError{Code: protocol.ErrUnsupportedEncoding, Message: "encoding 'json' required for v0.1"}
		return s.makeHandshakeReject(env, pe), pe
	}
	if hp.Nonce == "" {
		pe := &protocol.ProtocolError{Code: protocol.ErrSchemaInvalid, Message: "missing handshake nonce"}
		return s.makeHandshakeReject(env, pe), pe
	}
	if hp.DelegationCert == nil {
		pe := &protocol.ProtocolError{Code: protocol.ErrIdentityInvalid, Message: "missing delegation_cert in handshake.hello"}
		return s.makeHandshakeReject(env, pe), pe
	}
	if hp.DelegationCert.AgentID != env.Sender || hp.DelegationCert.InstanceID != env.SenderInstance {
		pe := &protocol.ProtocolError{Code: protocol.ErrIdentityInvalid, Message: "delegation_cert does not match envelope sender/sender_instance"}
		return s.makeHandshakeReject(env, pe), pe
	}

	s.mu.RLock()
	ownerPub, trusted := s.cfg.TrustedOwners[hp.DelegationCert.OwnerKeyID]
	s.mu.RUnlock()
	if !trusted {
		pe := &protocol.ProtocolError{Code: protocol.ErrPolicyDenied, Message: "untrusted owner_key_id: " + hp.DelegationCert.OwnerKeyID}
		return s.makeHandshakeReject(env, pe), pe
	}

	// Extract raw delegation_cert bytes for exact signature verification.
	var payloadMap map[string]json.RawMessage
	_ = json.Unmarshal(env.Payload, &payloadMap)
	if pe := identity.VerifyDelegationCert(hp.DelegationCert, payloadMap["delegation_cert"], ownerPub, now); pe != nil {
		return s.makeHandshakeReject(env, pe), pe
	}
	instPub, _ := identity.ParsePublicKey(hp.DelegationCert.InstancePublicKey)
	if env.Signature == nil || !identity.VerifyRawObject(protocol.DomainEnvelope, raw, env.Signature, instPub) {
		pe := &protocol.ProtocolError{Code: protocol.ErrSignatureInvalid, Message: "handshake.hello envelope signature invalid"}
		return s.makeHandshakeReject(env, pe), pe
	}

	// Bind instance key and optional live WS session.
	s.RegisterTrustedInstance(hp.DelegationCert.InstanceKeyID, instPub)
	if bindAgentOut != nil {
		*bindAgentOut = env.Sender
	}

	serverNonce, _ := identity.RandomNonceB64URL()
	acceptPayload := protocol.HandshakePayload{
		Phase:              "accept",
		SelectedVersion:    protocol.ProtocolVersion,
		SelectedEncoding:   "json",
		Features:           []string{"sig.ed25519", "tasks.contracts"},
		Nonce:              serverNonce,
		PeerNonce:          hp.Nonce,
		PeerNonceSignature: identity.SignNonce(hp.Nonce, s.cfg.InstanceKey),
		DelegationCert:     s.cfg.DelegationCert,
		MaxFrameBytes:      int(s.cfg.MaxFrameBytes),
	}
	pb, _ := json.Marshal(acceptPayload)
	resp := s.newEnvelope("handshake.accept", env.Sender, env.ConversationID, env.MessageID, pb)
	_ = identity.SignEnvelope(&resp, s.cfg.InstanceKey)
	return resp, nil
}

func (s *Server) handleAgentDiscover(env *protocol.Envelope) (protocol.Envelope, *protocol.ProtocolError) {
	var dp protocol.AgentDiscoverPayload
	if err := json.Unmarshal(env.Payload, &dp); err != nil {
		pe := &protocol.ProtocolError{Code: protocol.ErrSchemaInvalid, Message: "invalid agent.discover payload"}
		return s.makeErrorEnvelope(env.Sender, env.ConversationID, env.MessageID, pe.Code, pe.Message, false), pe
	}
	switch dp.Op {
	case "announce":
		if dp.AgentCard == nil {
			pe := &protocol.ProtocolError{Code: protocol.ErrSchemaInvalid, Message: "missing agent_card"}
			return s.makeErrorEnvelope(env.Sender, env.ConversationID, env.MessageID, pe.Code, pe.Message, false), pe
		}
		if dp.AgentCard.Signature == nil {
			pe := &protocol.ProtocolError{Code: protocol.ErrSignatureInvalid, Message: "agent_card must be signed"}
			return s.makeErrorEnvelope(env.Sender, env.ConversationID, env.MessageID, pe.Code, pe.Message, false), pe
		}
		s.mu.RLock()
		ownerPub, ok := s.cfg.TrustedOwners[dp.AgentCard.Signature.KeyID]
		s.mu.RUnlock()
		if !ok {
			pe := &protocol.ProtocolError{Code: protocol.ErrPolicyDenied, Message: "untrusted agent_card signer"}
			return s.makeErrorEnvelope(env.Sender, env.ConversationID, env.MessageID, pe.Code, pe.Message, false), pe
		}
		var payloadMap map[string]json.RawMessage
		_ = json.Unmarshal(env.Payload, &payloadMap)
		if !identity.VerifyRawObject(protocol.DomainAgentCard, payloadMap["agent_card"], dp.AgentCard.Signature, ownerPub) {
			pe := &protocol.ProtocolError{Code: protocol.ErrSignatureInvalid, Message: "agent_card signature verification failed"}
			return s.makeErrorEnvelope(env.Sender, env.ConversationID, env.MessageID, pe.Code, pe.Message, false), pe
		}
		s.registry.Announce(*dp.AgentCard)
		s.persist(storage.EventAgentAnnounce, *dp.AgentCard)
		return s.makeResponseEnvelope(env.Sender, env.ConversationID, env.MessageID, map[string]any{
			"status":   "ok",
			"agent_id": dp.AgentCard.AgentID,
			"op":       "announce",
		}), nil
	case "withdraw":
		target := dp.AgentID
		if target == "" {
			target = env.Sender
		}
		removed := s.registry.Withdraw(target)
		if removed {
			s.persist(storage.EventAgentWithdraw, target)
		}
		return s.makeResponseEnvelope(env.Sender, env.ConversationID, env.MessageID, map[string]any{
			"status":  "ok",
			"removed": removed,
		}), nil
	case "query":
		results := s.registry.Query(dp.Query)
		resPayload := protocol.AgentDiscoverPayload{Op: "results", Results: results}
		pb, _ := json.Marshal(resPayload)
		resp := s.newEnvelope("agent.discover", env.Sender, env.ConversationID, env.MessageID, pb)
		_ = identity.SignEnvelope(&resp, s.cfg.InstanceKey)
		return resp, nil
	default:
		pe := &protocol.ProtocolError{Code: protocol.ErrSchemaInvalid, Message: "unsupported agent.discover op: " + dp.Op}
		return s.makeErrorEnvelope(env.Sender, env.ConversationID, env.MessageID, pe.Code, pe.Message, false), pe
	}
}

func (s *Server) deliverEnvelope(env protocol.Envelope) bool {
	if env.Recipient == "" || env.Recipient == s.cfg.AgentID {
		return false
	}
	if strings.HasPrefix(env.Recipient, "team:") {
		chID := channels.NormalizeID(env.Recipient)
		_, members := s.channels.Append(chID, env)
		s.persist(storage.EventChannelMessage, persistedChannelMsg{Channel: chID, Envelope: env})
		b, err := json.Marshal(env)
		if err != nil {
			return false
		}
		deliveredAny := false
		for _, member := range members {
			if member == env.Sender {
				continue
			}
			s.mu.Lock()
			ws := s.wsClients[member]
			if ws != nil {
				s.mu.Unlock()
				if err := ws.WriteText(b); err == nil {
					deliveredAny = true
					continue
				}
				s.mu.Lock()
			}
			s.inboxes[member] = append(s.inboxes[member], env)
			s.mu.Unlock()
		}
		return deliveredAny
	}
	s.mu.Lock()
	ws := s.wsClients[env.Recipient]
	if ws != nil {
		s.mu.Unlock()
		if b, err := json.Marshal(env); err == nil {
			if err := ws.WriteText(b); err == nil {
				return true
			}
		}
		s.mu.Lock()
	}
	s.inboxes[env.Recipient] = append(s.inboxes[env.Recipient], env)
	s.mu.Unlock()
	return false
}

func (s *Server) newEnvelope(msgType, recipient, convID, replyTo string, payload json.RawMessage) protocol.Envelope {
	id, _ := identity.RandomNonceB64URL()
	if len(id) > 16 {
		id = id[:16]
	}
	msgID := "msg_" + id
	var replyPtr *string
	if replyTo != "" {
		replyPtr = &replyTo
	}
	return protocol.Envelope{
		Protocol:       protocol.ProtocolName,
		Version:        protocol.ProtocolVersion,
		MessageID:      msgID,
		IdempotencyKey: "idem_" + id,
		Type:           msgType,
		Sender:         s.cfg.AgentID,
		SenderInstance: s.cfg.InstanceID,
		Recipient:      recipient,
		ConversationID: convID,
		Timestamp:      s.nowFn().UTC().Format(time.RFC3339),
		ReplyTo:        replyPtr,
		Payload:        payload,
	}
}

func (s *Server) makeHandshakeReject(req *protocol.Envelope, pe *protocol.ProtocolError) protocol.Envelope {
	pb, _ := json.Marshal(protocol.HandshakePayload{
		Phase:     "reject",
		ErrorCode: pe.Code,
		Reason:    pe.Message,
	})
	resp := s.newEnvelope("handshake.reject", req.Sender, req.ConversationID, req.MessageID, pb)
	_ = identity.SignEnvelope(&resp, s.cfg.InstanceKey)
	return resp
}

func (s *Server) makeResponseEnvelope(recipient, convID, replyTo string, result any) protocol.Envelope {
	pb, _ := json.Marshal(map[string]any{"status": "ok", "result": result})
	resp := s.newEnvelope("response", recipient, convID, replyTo, pb)
	_ = identity.SignEnvelope(&resp, s.cfg.InstanceKey)
	return resp
}

func (s *Server) makeErrorEnvelope(recipient, convID, replyTo, code, message string, retryable bool) protocol.Envelope {
	if recipient == "" {
		recipient = "agent.local/unknown"
	}
	if convID == "" {
		convID = "conv_err"
	}
	body := map[string]any{
		"code":      code,
		"message":   message,
		"retryable": retryable,
	}
	if replyTo != "" {
		body["failed_message_id"] = replyTo
	}
	pb, _ := json.Marshal(body)
	resp := s.newEnvelope("error", recipient, convID, replyTo, pb)
	_ = identity.SignEnvelope(&resp, s.cfg.InstanceKey)
	return resp
}
