package protocol

import (
	"encoding/json"
	"time"
)

const (
	ProtocolName    = "macaw"
	ProtocolVersion = "0.1"

	DomainEnvelope       = "macaw:envelope:v0.1"
	DomainDelegation     = "macaw:delegation:v0.1"
	DomainCapability     = "macaw:capability:v0.1"
	DomainAgentCard      = "macaw:agent-card:v0.1"
	DomainHandshakeNonce = "macaw:handshake-nonce:v0.1"

	DefaultMaxFrameBytes = 1048576
	DefaultClockSkew     = 60 * time.Second
	DefaultDedupWindow   = 24 * time.Hour
)

// Standard error codes defined in specification/protocol.md.
const (
	ErrSchemaInvalid        = "SCHEMA_INVALID"
	ErrUnsupportedVersion   = "UNSUPPORTED_VERSION"
	ErrUnsupportedEncoding  = "UNSUPPORTED_ENCODING"
	ErrSignatureInvalid     = "SIGNATURE_INVALID"
	ErrIdentityInvalid      = "IDENTITY_INVALID"
	ErrReplayDetected       = "REPLAY_DETECTED"
	ErrPermissionDenied     = "PERMISSION_DENIED"
	ErrPolicyDenied         = "POLICY_DENIED"
	ErrNotFound             = "NOT_FOUND"
	ErrInvalidTransition    = "INVALID_TRANSITION"
	ErrConflictDetected     = "CONFLICT_DETECTED"
	ErrRateLimited          = "RATE_LIMITED"
	ErrTransportUnavailable = "TRANSPORT_UNAVAILABLE"
	ErrInternalError        = "INTERNAL_ERROR"
)

// ProtocolError is a structured MACAW protocol error.
type ProtocolError struct {
	Code      string `json:"code"`
	Message   string `json:"message"`
	Retryable bool   `json:"retryable"`
}

func (e *ProtocolError) Error() string {
	return e.Code + ": " + e.Message
}

// HLC is a Hybrid Logical Clock tuple.
type HLC struct {
	WallMS  int64  `json:"wall_ms"`
	Logical int64  `json:"logical"`
	NodeID  string `json:"node_id"`
}

// CompareHLC compares two HLC timestamps lexicographically (-1, 0, 1).
func CompareHLC(a, b HLC) int {
	if a.WallMS != b.WallMS {
		if a.WallMS < b.WallMS {
			return -1
		}
		return 1
	}
	if a.Logical != b.Logical {
		if a.Logical < b.Logical {
			return -1
		}
		return 1
	}
	if a.NodeID < b.NodeID {
		return -1
	}
	if a.NodeID > b.NodeID {
		return 1
	}
	return 0
}

// Signature represents a detached Ed25519 signature.
type Signature struct {
	Alg   string `json:"alg"`
	KeyID string `json:"key_id"`
	Value string `json:"value"`
}

// Delivery metadata for QoS and retry tracking.
type Delivery struct {
	QoS     string `json:"qos,omitempty"`
	Attempt int    `json:"attempt,omitempty"`
}

// Envelope is the canonical MACAW v0.1 message envelope.
type Envelope struct {
	Protocol           string          `json:"protocol"`
	Version            string          `json:"version"`
	MessageID          string          `json:"message_id"`
	IdempotencyKey     string          `json:"idempotency_key"`
	Type               string          `json:"type"`
	Sender             string          `json:"sender"`
	SenderInstance     string          `json:"sender_instance"`
	Recipient          string          `json:"recipient"`
	ConversationID     string          `json:"conversation_id"`
	CorrelationID      *string         `json:"correlation_id,omitempty"`
	ProjectID          *string         `json:"project_id,omitempty"`
	Timestamp          string          `json:"timestamp"`
	ExpiresAt          string          `json:"expires_at,omitempty"`
	ReplyTo            *string         `json:"reply_to,omitempty"`
	HLC                *HLC            `json:"hlc,omitempty"`
	Payload            json.RawMessage `json:"payload"`
	CapabilityTokenRef *string         `json:"capability_token_ref,omitempty"`
	Delivery           *Delivery       `json:"delivery,omitempty"`
	Extensions         json.RawMessage `json:"extensions,omitempty"`
	Signature          *Signature      `json:"signature,omitempty"`
}

// DelegationCert binds an Instance key to an Agent and Owner root key.
type DelegationCert struct {
	CertType          string     `json:"cert_type"`
	Version           string     `json:"version"`
	CertID            string     `json:"cert_id"`
	OwnerID           string     `json:"owner_id"`
	OwnerKeyID        string     `json:"owner_key_id"`
	AgentID           string     `json:"agent_id"`
	InstanceID        string     `json:"instance_id"`
	InstancePublicKey string     `json:"instance_public_key"`
	InstanceKeyID     string     `json:"instance_key_id"`
	IssuedAt          string     `json:"issued_at"`
	ExpiresAt         string     `json:"expires_at"`
	AllowedScopes     []string   `json:"allowed_scopes"`
	SupersedesKeyID   *string    `json:"supersedes_key_id"`
	Signature         *Signature `json:"signature,omitempty"`
}

// CapabilityToken grants explicit, scoped, attenuatable permissions.
type CapabilityToken struct {
	TokenType     string     `json:"token_type"`
	Version       string     `json:"version"`
	TokenID       string     `json:"token_id"`
	IssuerAgent   string     `json:"issuer_agent"`
	IssuerKeyID   string     `json:"issuer_key_id"`
	SubjectAgent  string     `json:"subject_agent"`
	ProjectID     string     `json:"project_id"`
	Permissions   []string   `json:"permissions"`
	Resources     []string   `json:"resources"`
	IssuedAt      string     `json:"issued_at"`
	ExpiresAt     string     `json:"expires_at"`
	ParentTokenID *string    `json:"parent_token_id"`
	Delegatable   bool       `json:"delegatable"`
	Signature     *Signature `json:"signature,omitempty"`
}

// Endpoint describes a reachable network address for an agent.
type Endpoint struct {
	Transport string `json:"transport"`
	URI       string `json:"uri"`
}

// AgentCard describes a registered agent and its capabilities.
type AgentCard struct {
	CardType         string     `json:"card_type"`
	Version          string     `json:"version"`
	AgentID          string     `json:"agent_id"`
	OwnerID          string     `json:"owner_id"`
	DIDKey           string     `json:"did_key,omitempty"`
	DisplayName      string     `json:"display_name"`
	Description      string     `json:"description,omitempty"`
	Capabilities     []string   `json:"capabilities"`
	ProtocolVersions []string   `json:"protocol_versions"`
	Transports       []string   `json:"transports"`
	Endpoints        []Endpoint `json:"endpoints,omitempty"`
	Status           string     `json:"status"`
	Visibility       string     `json:"visibility"`
	TTLSeconds       int        `json:"ttl_seconds"`
	UpdatedAt        string     `json:"updated_at"`
	Signature        *Signature `json:"signature,omitempty"`
}

// HandshakePayload carries hello/accept/reject fields.
type HandshakePayload struct {
	Phase              string          `json:"phase"`
	SupportedVersions  []string        `json:"supported_versions,omitempty"`
	SelectedVersion    string          `json:"selected_version,omitempty"`
	Encodings          []string        `json:"encodings,omitempty"`
	SelectedEncoding   string          `json:"selected_encoding,omitempty"`
	Transports         []string        `json:"transports,omitempty"`
	Features           []string        `json:"features,omitempty"`
	Nonce              string          `json:"nonce,omitempty"`
	PeerNonce          string          `json:"peer_nonce,omitempty"`
	PeerNonceSignature *Signature      `json:"peer_nonce_signature,omitempty"`
	DelegationCert     *DelegationCert `json:"delegation_cert,omitempty"`
	MaxFrameBytes      int             `json:"max_frame_bytes,omitempty"`
	ErrorCode          string          `json:"error_code,omitempty"`
	Reason             string          `json:"reason,omitempty"`
}

// AgentDiscoverQuery filters registry queries.
type AgentDiscoverQuery struct {
	AgentID         string   `json:"agent_id,omitempty"`
	OwnerID         string   `json:"owner_id,omitempty"`
	CapabilitiesAll []string `json:"capabilities_all,omitempty"`
	CapabilitiesAny []string `json:"capabilities_any,omitempty"`
	ProtocolVersion string   `json:"protocol_version,omitempty"`
	Status          string   `json:"status,omitempty"`
	Cursor          *string  `json:"cursor,omitempty"`
	Limit           int      `json:"limit,omitempty"`
}

// AgentDiscoverPayload carries registry query/announce/withdraw/results ops.
type AgentDiscoverPayload struct {
	Op         string              `json:"op"`
	Query      *AgentDiscoverQuery `json:"query,omitempty"`
	AgentCard  *AgentCard          `json:"agent_card,omitempty"`
	AgentID    string              `json:"agent_id,omitempty"`
	Results    []AgentCard         `json:"results,omitempty"`
	NextCursor *string             `json:"next_cursor,omitempty"`
}

// TaskUpdatePayload represents an immutable task state transition event.
type TaskUpdatePayload struct {
	ContractID    string  `json:"contract_id"`
	FromState     string  `json:"from_state"`
	ToState       string  `json:"to_state"`
	ProgressPct   float64 `json:"progress_pct,omitempty"`
	Summary       string  `json:"summary,omitempty"`
	BlockerRef    string  `json:"blocker_ref,omitempty"`
	Reason        string  `json:"reason,omitempty"`
	PrevEventHash string  `json:"prev_event_hash,omitempty"`
}

// Deliverable describes a task output artifact.
type Deliverable struct {
	DeliverableID string `json:"deliverable_id"`
	Name          string `json:"name"`
	Kind          string `json:"kind"`
	Path          string `json:"path,omitempty"`
	ContentHash   string `json:"content_hash,omitempty"`
	URI           string `json:"uri,omitempty"`
}

// TaskContract defines structured delegated work with explicit path ownership.
type TaskContract struct {
	ContractID           string        `json:"contract_id"`
	ProjectID            string        `json:"project_id"`
	Objective            string        `json:"objective"`
	RequesterAgent       string        `json:"requester_agent"`
	AssignedAgent        string        `json:"assigned_agent"`
	Requirements         []string      `json:"requirements"`
	Constraints          []string      `json:"constraints,omitempty"`
	ContextRefs          []string      `json:"context_refs,omitempty"`
	AllowedPaths         []string      `json:"allowed_paths,omitempty"`
	AllowedResources     []string      `json:"allowed_resources,omitempty"`
	Dependencies         []string      `json:"dependencies,omitempty"`
	Deliverables         []Deliverable `json:"deliverables"`
	CompletionConditions []string      `json:"completion_conditions"`
	Deadline             string        `json:"deadline,omitempty"`
}

// TaskRequestPayload wraps a proposed TaskContract.
type TaskRequestPayload struct {
	Contract TaskContract `json:"contract"`
	Note     string       `json:"note,omitempty"`
}

// TaskCompletePayload reports task completion with deliverable refs.
type TaskCompletePayload struct {
	ContractID        string        `json:"contract_id"`
	Status            string        `json:"status"`
	Summary           string        `json:"summary"`
	Deliverables      []Deliverable `json:"deliverables"`
	VerificationNotes string        `json:"verification_notes,omitempty"`
	PrevEventHash     string        `json:"prev_event_hash,omitempty"`
}

// ContextRecord is a single versioned entry in a Shared Context Space.
type ContextRecord struct {
	RecordID       string          `json:"record_id"`
	SpaceID        string          `json:"space_id"`
	Key            string          `json:"key"`
	Version        int             `json:"version"`
	PrevHashes     []string        `json:"prev_hashes,omitempty"`
	Op             string          `json:"op"`
	Content        json.RawMessage `json:"content,omitempty"`
	ContentHash    string          `json:"content_hash"`
	ConflictPolicy string          `json:"conflict_policy"`
	MergeStrategy  string          `json:"merge_strategy,omitempty"`
	Retention      string          `json:"retention"`
	ExpiresAt      string          `json:"expires_at,omitempty"`
	SourceAgent    string          `json:"source_agent"`
	SourceInstance string          `json:"source_instance"`
	HLC            HLC             `json:"hlc"`
	Timestamp      string          `json:"timestamp"`
}

// ContextSyncPayload carries snapshot, delta, or event context updates.
type ContextSyncPayload struct {
	SpaceID      string          `json:"space_id"`
	SyncMode     string          `json:"sync_mode"`
	SinceCursor  *string         `json:"since_cursor,omitempty"`
	Cursor       string          `json:"cursor"`
	SnapshotHash string          `json:"snapshot_hash,omitempty"`
	Records      []ContextRecord `json:"records"`
	HasMore      bool            `json:"has_more,omitempty"`
}

// ConflictEntry records a detected context or workspace path conflict.
type ConflictEntry struct {
	ConflictID     string   `json:"conflict_id"`
	Kind           string   `json:"kind"` // "context_divergence" | "path_overlap"
	ScopeID        string   `json:"scope_id"`
	Key            string   `json:"key"`
	Policy         string   `json:"policy"`
	Actors         []string `json:"actors"`
	Refs           []string `json:"refs"`
	Summary        string   `json:"summary"`
	DetectedAt     string   `json:"detected_at"`
	Resolved       bool     `json:"resolved,omitempty"`
	ResolvedBy     string   `json:"resolved_by,omitempty"`
	ResolutionNote string   `json:"resolution_note,omitempty"`
	ResolvedAt     string   `json:"resolved_at,omitempty"`
}

// AllowedTaskTransitions mirrors specification/tasks.md section 2.1.
var AllowedTaskTransitions = map[string]map[string]bool{
	"PROPOSED":    {"REVIEWED": true, "ACCEPTED": true, "REJECTED": true, "CANCELLED": true},
	"REVIEWED":    {"ACCEPTED": true, "REJECTED": true, "CANCELLED": true},
	"ACCEPTED":    {"IN_PROGRESS": true, "BLOCKED": true, "CANCELLED": true},
	"IN_PROGRESS": {"BLOCKED": true, "COMPLETED": true, "CANCELLED": true},
	"BLOCKED":     {"IN_PROGRESS": true, "CANCELLED": true},
	"COMPLETED":   {"INTEGRATED": true, "IN_PROGRESS": true, "CANCELLED": true},
	"INTEGRATED":  {},
	"REJECTED":    {},
	"CANCELLED":   {},
}

// IsValidTaskTransition checks whether from -> to is permitted.
func IsValidTaskTransition(from, to string) bool {
	next, ok := AllowedTaskTransitions[from]
	if !ok {
		return false
	}
	return next[to]
}

// ValidateEnvelopeStructure validates required envelope fields and version.
func ValidateEnvelopeStructure(env *Envelope) *ProtocolError {
	if env.Protocol != ProtocolName {
		return &ProtocolError{Code: ErrSchemaInvalid, Message: "protocol must be 'macaw'"}
	}
	if env.Version != ProtocolVersion {
		return &ProtocolError{Code: ErrUnsupportedVersion, Message: "unsupported protocol version: " + env.Version}
	}
	if env.MessageID == "" || env.IdempotencyKey == "" || env.Type == "" ||
		env.Sender == "" || env.SenderInstance == "" || env.Recipient == "" ||
		env.ConversationID == "" || env.Timestamp == "" || len(env.Payload) == 0 {
		return &ProtocolError{Code: ErrSchemaInvalid, Message: "missing required envelope field"}
	}
	if _, err := time.Parse(time.RFC3339Nano, env.Timestamp); err != nil {
		return &ProtocolError{Code: ErrSchemaInvalid, Message: "invalid RFC3339 timestamp"}
	}
	if env.ExpiresAt != "" {
		if _, err := time.Parse(time.RFC3339Nano, env.ExpiresAt); err != nil {
			return &ProtocolError{Code: ErrSchemaInvalid, Message: "invalid RFC3339 expires_at"}
		}
	}
	return nil
}
