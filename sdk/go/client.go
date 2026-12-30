package macaw

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/itsjustayush/MACAW/core/identity"
	"github.com/itsjustayush/MACAW/core/protocol"
	"github.com/itsjustayush/MACAW/core/transport"
)

// Client is a minimal idiomatic Go client SDK for MACAW v0.1 hubs.
type Client struct {
	AgentID        string
	InstanceID     string
	OwnerID        string
	OwnerKey       *identity.KeyPair
	InstanceKey    *identity.KeyPair
	DelegationCert *protocol.DelegationCert
	HubAgentID     string

	baseURL    string
	httpClient *http.Client
	ws         *transport.WebSocketConn
}

// Config configures a new Go MACAW Client.
type Config struct {
	AgentID    string
	InstanceID string
	OwnerID    string
	OwnerKey   *identity.KeyPair
	HubAgentID string
	HTTPClient *http.Client
}

// NewClient creates a new Go Client with an Owner-signed DelegationCert.
// If OwnerKey is nil, it derives the TEST-ONLY conformance key for owner.local/alice.
func NewClient(cfg Config) (*Client, error) {
	if cfg.AgentID == "" {
		return nil, fmt.Errorf("AgentID is required")
	}
	if cfg.OwnerID == "" {
		cfg.OwnerID = "owner.local/alice"
	}
	if cfg.HubAgentID == "" {
		cfg.HubAgentID = "agent.local/hub"
	}
	if cfg.InstanceID == "" {
		id, _ := identity.RandomNonceB64URL()
		cfg.InstanceID = "inst_" + id[:10]
	}
	ownerKP := cfg.OwnerKey
	if ownerKP == nil {
		seed := sha256.Sum256([]byte("macaw:test-only-seed:v0.1:" + cfg.OwnerID))
		var err error
		ownerKP, err = identity.KeyPairFromSeed(seed[:])
		if err != nil {
			return nil, err
		}
	}
	instKP, err := identity.GenerateKeyPair()
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	cert := &protocol.DelegationCert{
		CertType:          "macaw.delegation",
		Version:           protocol.ProtocolVersion,
		CertID:            "cert_" + cfg.InstanceID,
		OwnerID:           cfg.OwnerID,
		OwnerKeyID:        ownerKP.KeyID,
		AgentID:           cfg.AgentID,
		InstanceID:        cfg.InstanceID,
		InstancePublicKey: instKP.PubB64URL,
		InstanceKeyID:     instKP.KeyID,
		IssuedAt:          now.Add(-time.Minute).Format(time.RFC3339),
		ExpiresAt:         now.Add(30 * 24 * time.Hour).Format(time.RFC3339),
		AllowedScopes:     []string{"*"},
	}
	canon, err := identity.CanonicalizeWithoutSignature(cert)
	if err != nil {
		return nil, err
	}
	cert.Signature = identity.SignBytes(protocol.DomainDelegation, canon, ownerKP)

	hc := cfg.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: 10 * time.Second}
	}
	return &Client{
		AgentID:        cfg.AgentID,
		InstanceID:     cfg.InstanceID,
		OwnerID:        cfg.OwnerID,
		OwnerKey:       ownerKP,
		InstanceKey:    instKP,
		DelegationCert: cert,
		HubAgentID:     cfg.HubAgentID,
		httpClient:     hc,
	}, nil
}

// Connect performs a signed handshake over HTTP ("http") or WebSocket ("websocket").
func (c *Client) Connect(ctx context.Context, baseURL, transportMode string) (*protocol.Envelope, error) {
	c.baseURL = strings.TrimRight(baseURL, "/")
	nonce, err := identity.RandomNonceB64URL()
	if err != nil {
		return nil, err
	}
	pb, _ := json.Marshal(protocol.HandshakePayload{
		Phase:             "hello",
		SupportedVersions: []string{protocol.ProtocolVersion},
		Encodings:         []string{"json"},
		Transports:        []string{"http", "websocket"},
		Features:          []string{"sig.ed25519", "tasks.contracts"},
		Nonce:             nonce,
		DelegationCert:    c.DelegationCert,
		MaxFrameBytes:     protocol.DefaultMaxFrameBytes,
	})
	hello, err := c.signedEnvelope("handshake.hello", c.HubAgentID, "", pb)
	if err != nil {
		return nil, err
	}

	var resp protocol.Envelope
	switch transportMode {
	case "", "http":
		resp, err = c.postEnvelope(ctx, hello)
	case "websocket":
		u, uerr := url.Parse(c.baseURL)
		if uerr != nil {
			return nil, uerr
		}
		ws, werr := transport.DialWebSocket(u.Host, "/macaw/v0.1/ws")
		if werr != nil {
			return nil, werr
		}
		b, _ := json.Marshal(hello)
		if werr := ws.WriteClientText(b); werr != nil {
			_ = ws.Close()
			return nil, werr
		}
		frame, rerr := ws.ReadText(protocol.DefaultMaxFrameBytes)
		if rerr != nil {
			_ = ws.Close()
			return nil, rerr
		}
		if rerr := json.Unmarshal(frame, &resp); rerr != nil {
			_ = ws.Close()
			return nil, rerr
		}
		c.ws = ws
	default:
		return nil, fmt.Errorf("unsupported transport: %s", transportMode)
	}
	if err != nil {
		return nil, err
	}
	if resp.Type != "handshake.accept" {
		return nil, fmt.Errorf("handshake rejected: %s (%s)", resp.Type, string(resp.Payload))
	}
	var accept protocol.HandshakePayload
	if err := json.Unmarshal(resp.Payload, &accept); err != nil {
		return nil, err
	}
	if accept.PeerNonce != nonce {
		return nil, fmt.Errorf("handshake peer_nonce mismatch")
	}
	if accept.DelegationCert != nil {
		hubPub, err := identity.ParsePublicKey(accept.DelegationCert.InstancePublicKey)
		if err != nil || !identity.VerifyNonceSignature(nonce, accept.PeerNonceSignature, hubPub) {
			return nil, fmt.Errorf("handshake peer_nonce_signature verification failed")
		}
	}
	return &resp, nil
}

// Register announces an Owner-signed AgentCard to the hub registry.
func (c *Client) Register(ctx context.Context, displayName string, capabilities []string, visibility string) error {
	if visibility == "" {
		visibility = "org"
	}
	card := protocol.AgentCard{
		CardType:         "macaw.agent-card",
		Version:          protocol.ProtocolVersion,
		AgentID:          c.AgentID,
		OwnerID:          c.OwnerID,
		DisplayName:      displayName,
		Capabilities:     capabilities,
		ProtocolVersions: []string{protocol.ProtocolVersion},
		Transports:       []string{"http", "websocket"},
		Status:           "available",
		Visibility:       visibility,
		TTLSeconds:       120,
		UpdatedAt:        time.Now().UTC().Format(time.RFC3339),
	}
	canon, err := identity.CanonicalizeWithoutSignature(card)
	if err != nil {
		return err
	}
	card.Signature = identity.SignBytes(protocol.DomainAgentCard, canon, c.OwnerKey)
	pb, _ := json.Marshal(protocol.AgentDiscoverPayload{Op: "announce", AgentCard: &card})
	env, err := c.signedEnvelope("agent.discover", c.HubAgentID, "", pb)
	if err != nil {
		return err
	}
	_, err = c.postEnvelope(ctx, env)
	return err
}

// Discover queries registered non-private agents matching all required capabilities.
func (c *Client) Discover(ctx context.Context, capabilitiesAll []string) ([]protocol.AgentCard, error) {
	pb, _ := json.Marshal(protocol.AgentDiscoverPayload{
		Op: "query",
		Query: &protocol.AgentDiscoverQuery{
			CapabilitiesAll: capabilitiesAll,
			ProtocolVersion: protocol.ProtocolVersion,
			Limit:           50,
		},
	})
	env, err := c.signedEnvelope("agent.discover", c.HubAgentID, "", pb)
	if err != nil {
		return nil, err
	}
	resp, err := c.postEnvelope(ctx, env)
	if err != nil {
		return nil, err
	}
	var dp protocol.AgentDiscoverPayload
	if err := json.Unmarshal(resp.Payload, &dp); err != nil {
		return nil, err
	}
	return dp.Results, nil
}

// Send sends a signed message envelope to a recipient agent over HTTP.
func (c *Client) Send(ctx context.Context, to, content, conversationID string) (protocol.Envelope, error) {
	pb, _ := json.Marshal(map[string]string{"content": content, "content_type": "text/markdown"})
	env, err := c.signedEnvelope("message", to, conversationID, pb)
	if err != nil {
		return protocol.Envelope{}, err
	}
	return c.postEnvelope(ctx, env)
}

// PollInbox drains queued persistent envelopes for this agent.
func (c *Client) PollInbox(ctx context.Context) ([]protocol.Envelope, error) {
	u := c.baseURL + "/macaw/v0.1/inbox?agent_id=" + url.QueryEscape(c.AgentID)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var body struct {
		Messages []protocol.Envelope `json:"messages"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		return nil, err
	}
	return body.Messages, nil
}

// ReadWS reads the next pushed envelope when connected via WebSocket.
func (c *Client) ReadWS() (protocol.Envelope, error) {
	if c.ws == nil {
		return protocol.Envelope{}, fmt.Errorf("not connected via WebSocket")
	}
	raw, err := c.ws.ReadText(protocol.DefaultMaxFrameBytes)
	if err != nil {
		return protocol.Envelope{}, err
	}
	var env protocol.Envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return protocol.Envelope{}, err
	}
	return env, nil
}

// Close closes any active WebSocket connection.
func (c *Client) Close() error {
	if c.ws != nil {
		return c.ws.Close()
	}
	return nil
}

func (c *Client) signedEnvelope(msgType, recipient, convID string, payload json.RawMessage) (protocol.Envelope, error) {
	id, _ := identity.RandomNonceB64URL()
	if len(id) > 12 {
		id = id[:12]
	}
	if convID == "" {
		convID = "conv_" + id
	}
	now := time.Now().UTC()
	env := protocol.Envelope{
		Protocol:       protocol.ProtocolName,
		Version:        protocol.ProtocolVersion,
		MessageID:      "msg_" + id,
		IdempotencyKey: "idem_" + id,
		Type:           msgType,
		Sender:         c.AgentID,
		SenderInstance: c.InstanceID,
		Recipient:      recipient,
		ConversationID: convID,
		Timestamp:      now.Format(time.RFC3339),
		ExpiresAt:      now.Add(time.Hour).Format(time.RFC3339),
		Payload:        payload,
	}
	if err := identity.SignEnvelope(&env, c.InstanceKey); err != nil {
		return protocol.Envelope{}, err
	}
	return env, nil
}

func (c *Client) postEnvelope(ctx context.Context, env protocol.Envelope) (protocol.Envelope, error) {
	b, err := json.Marshal(env)
	if err != nil {
		return protocol.Envelope{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/macaw/v0.1/messages", bytes.NewReader(b))
	if err != nil {
		return protocol.Envelope{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return protocol.Envelope{}, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return protocol.Envelope{}, err
	}
	var out protocol.Envelope
	if err := json.Unmarshal(body, &out); err != nil {
		return protocol.Envelope{}, fmt.Errorf("HTTP %d: %s", resp.StatusCode, string(body))
	}
	if resp.StatusCode >= 400 {
		return out, fmt.Errorf("HTTP %d: %s", resp.StatusCode, string(out.Payload))
	}
	return out, nil
}
