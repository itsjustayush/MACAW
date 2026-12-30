package main

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/itsjustayush/MACAW/core/channels"
	"github.com/itsjustayush/MACAW/core/collaboration"
	"github.com/itsjustayush/MACAW/core/identity"
	"github.com/itsjustayush/MACAW/core/protocol"
	"github.com/itsjustayush/MACAW/core/transport"
)

const defaultURL = "http://127.0.0.1:7700"

type agentSession struct {
	baseURL  string
	agentID  string
	ownerID  string
	ownerKP  *identity.KeyPair
	instID   string
	instKP   *identity.KeyPair
	cert     *protocol.DelegationCert
	hubID    string
	ws       *transport.WebSocketConn
	httpCli  *http.Client
}

func normalizeAgentID(name string) string {
	s := strings.TrimSpace(name)
	if strings.HasPrefix(s, "agent.") {
		return s
	}
	s = strings.ToLower(s)
	s = strings.ReplaceAll(s, " ", "-")
	return "agent.local/" + s
}

func testOwnerKP(ownerID string) (*identity.KeyPair, error) {
	seed := sha256.Sum256([]byte("macaw:test-only-seed:v0.1:" + ownerID))
	return identity.KeyPairFromSeed(seed[:])
}

func newSession(baseURL, agentName, ownerID string) (*agentSession, error) {
	agentID := normalizeAgentID(agentName)
	ownerKP, err := testOwnerKP(ownerID)
	if err != nil {
		return nil, err
	}
	instKP, err := identity.GenerateKeyPair()
	if err != nil {
		return nil, err
	}
	randID, err := identity.RandomNonceB64URL()
	if err != nil {
		return nil, err
	}
	instID := "inst_" + randID[:10]
	now := time.Now().UTC()
	cert := &protocol.DelegationCert{
		CertType:          "macaw.delegation",
		Version:           protocol.ProtocolVersion,
		CertID:            "cert_" + instID,
		OwnerID:           ownerID,
		OwnerKeyID:        ownerKP.KeyID,
		AgentID:           agentID,
		InstanceID:        instID,
		InstancePublicKey: instKP.PubB64URL,
		InstanceKeyID:     instKP.KeyID,
		IssuedAt:          now.Add(-time.Minute).Format(time.RFC3339),
		ExpiresAt:         now.Add(24 * time.Hour).Format(time.RFC3339),
		AllowedScopes:     []string{"*"},
	}
	canon, err := identity.CanonicalizeWithoutSignature(cert)
	if err != nil {
		return nil, err
	}
	cert.Signature = identity.SignBytes(protocol.DomainDelegation, canon, ownerKP)

	return &agentSession{
		baseURL: strings.TrimRight(baseURL, "/"),
		agentID: agentID,
		ownerID: ownerID,
		ownerKP: ownerKP,
		instID:  instID,
		instKP:  instKP,
		cert:    cert,
		hubID:   "agent.local/hub",
		httpCli: &http.Client{Timeout: 10 * time.Second},
	}, nil
}

func (a *agentSession) signedEnv(msgType, recipient, convID, replyTo string, payload any) (protocol.Envelope, error) {
	pb, err := json.Marshal(payload)
	if err != nil {
		return protocol.Envelope{}, err
	}
	id, _ := identity.RandomNonceB64URL()
	if len(id) > 12 {
		id = id[:12]
	}
	if convID == "" {
		convID = "conv_" + id
	}
	var replyPtr *string
	if replyTo != "" {
		replyPtr = &replyTo
	}
	now := time.Now().UTC()
	env := protocol.Envelope{
		Protocol:       protocol.ProtocolName,
		Version:        protocol.ProtocolVersion,
		MessageID:      "msg_" + id,
		IdempotencyKey: "idem_" + id,
		Type:           msgType,
		Sender:         a.agentID,
		SenderInstance: a.instID,
		Recipient:      recipient,
		ConversationID: convID,
		Timestamp:      now.Format(time.RFC3339),
		ExpiresAt:      now.Add(time.Hour).Format(time.RFC3339),
		ReplyTo:        replyPtr,
		Payload:        pb,
	}
	if err := identity.SignEnvelope(&env, a.instKP); err != nil {
		return protocol.Envelope{}, err
	}
	return env, nil
}

func (a *agentSession) postEnv(env protocol.Envelope) (int, protocol.Envelope, error) {
	b, _ := json.Marshal(env)
	resp, err := a.httpCli.Post(a.baseURL+"/macaw/v0.1/messages", "application/json", bytes.NewReader(b))
	if err != nil {
		return 0, protocol.Envelope{}, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return resp.StatusCode, protocol.Envelope{}, err
	}
	var out protocol.Envelope
	if err := json.Unmarshal(body, &out); err != nil {
		return resp.StatusCode, protocol.Envelope{}, fmt.Errorf("HTTP %d: %s", resp.StatusCode, string(body))
	}
	return resp.StatusCode, out, nil
}

func (a *agentSession) handshake(useWS bool) error {
	nonce, err := identity.RandomNonceB64URL()
	if err != nil {
		return err
	}
	hello, err := a.signedEnv("handshake.hello", a.hubID, "conv_hs", "", protocol.HandshakePayload{
		Phase:             "hello",
		SupportedVersions: []string{protocol.ProtocolVersion},
		Encodings:         []string{"json"},
		Transports:        []string{"http", "websocket"},
		Features:          []string{"sig.ed25519", "tasks.contracts"},
		Nonce:             nonce,
		DelegationCert:    a.cert,
		MaxFrameBytes:     protocol.DefaultMaxFrameBytes,
	})
	if err != nil {
		return err
	}
	var resp protocol.Envelope
	if useWS {
		u, err := url.Parse(a.baseURL)
		if err != nil {
			return err
		}
		ws, err := transport.DialWebSocket(u.Host, "/macaw/v0.1/ws")
		if err != nil {
			return err
		}
		hb, _ := json.Marshal(hello)
		if err := ws.WriteClientText(hb); err != nil {
			_ = ws.Close()
			return err
		}
		frame, err := ws.ReadText(protocol.DefaultMaxFrameBytes)
		if err != nil {
			_ = ws.Close()
			return err
		}
		if err := json.Unmarshal(frame, &resp); err != nil {
			_ = ws.Close()
			return err
		}
		a.ws = ws
	} else {
		code, out, err := a.postEnv(hello)
		if err != nil {
			return err
		}
		if code >= 400 {
			return fmt.Errorf("handshake failed (HTTP %d): %s", code, string(out.Payload))
		}
		resp = out
	}
	if resp.Type != "handshake.accept" {
		return fmt.Errorf("handshake rejected: %s (%s)", resp.Type, string(resp.Payload))
	}
	return nil
}

func (a *agentSession) registerCard(displayName string, caps []string) error {
	card := protocol.AgentCard{
		CardType:         "macaw.agent-card",
		Version:          protocol.ProtocolVersion,
		AgentID:          a.agentID,
		OwnerID:          a.ownerID,
		DisplayName:      displayName,
		Capabilities:     caps,
		ProtocolVersions: []string{protocol.ProtocolVersion},
		Transports:       []string{"http", "websocket"},
		Status:           "available",
		Visibility:       "org",
		TTLSeconds:       300,
		UpdatedAt:        time.Now().UTC().Format(time.RFC3339),
	}
	canon, err := identity.CanonicalizeWithoutSignature(card)
	if err != nil {
		return err
	}
	card.Signature = identity.SignBytes(protocol.DomainAgentCard, canon, a.ownerKP)
	env, err := a.signedEnv("agent.discover", a.hubID, "conv_disc", "", protocol.AgentDiscoverPayload{
		Op:        "announce",
		AgentCard: &card,
	})
	if err != nil {
		return err
	}
	code, out, err := a.postEnv(env)
	if err != nil {
		return err
	}
	if code >= 400 {
		return fmt.Errorf("register failed (HTTP %d): %s", code, string(out.Payload))
	}
	return nil
}

func (a *agentSession) joinChannel(ch string) error {
	env, err := a.signedEnv("request", a.hubID, "conv_ch_"+channels.NormalizeID(ch), "", map[string]any{
		"action": "channel.join",
		"params": map[string]string{"channel": ch},
	})
	if err != nil {
		return err
	}
	code, out, err := a.postEnv(env)
	if err != nil {
		return err
	}
	if code >= 400 {
		return fmt.Errorf("join failed (HTTP %d): %s", code, string(out.Payload))
	}
	return nil
}

func (a *agentSession) sendToChannel(ch, text, replyTo string) (protocol.Envelope, error) {
	nid := channels.NormalizeID(ch)
	env, err := a.signedEnv("message", "team:"+nid, "conv_ch_"+nid, replyTo, map[string]string{
		"content":      text,
		"content_type": "text/plain",
	})
	if err != nil {
		return protocol.Envelope{}, err
	}
	code, out, err := a.postEnv(env)
	if err != nil {
		return protocol.Envelope{}, err
	}
	if code >= 400 {
		return out, fmt.Errorf("HTTP %d: %s", code, string(out.Payload))
	}
	return env, nil
}

func formatEnvelopeContent(env protocol.Envelope) string {
	switch env.Type {
	case "message":
		var p struct {
			Content string `json:"content"`
		}
		if json.Unmarshal(env.Payload, &p) == nil && p.Content != "" {
			return p.Content
		}
	case "task.request":
		var p protocol.TaskRequestPayload
		if json.Unmarshal(env.Payload, &p) == nil {
			return fmt.Sprintf("[TASK PROPOSED] %s paths=%v obj=%q", p.Contract.ContractID, p.Contract.AllowedPaths, p.Contract.Objective)
		}
	case "task.update":
		var p protocol.TaskUpdatePayload
		if json.Unmarshal(env.Payload, &p) == nil {
			return fmt.Sprintf("[TASK %s] %s (%s -> %s) %s", p.ToState, p.ContractID, p.FromState, p.ToState, p.Summary)
		}
	case "task.complete":
		var p protocol.TaskCompletePayload
		if json.Unmarshal(env.Payload, &p) == nil {
			return fmt.Sprintf("[TASK %s] %s %s", p.Status, p.ContractID, p.Summary)
		}
	}
	return fmt.Sprintf("[%s] %s", env.Type, string(env.Payload))
}

func usage() {
	fmt.Println(`MACAW v0.1 Terminal CLI (pure Go stdlib, cross-platform cmd/bash/Termux)

Commands:
  serve   [--addr 127.0.0.1:7700] [--trust-test-owner]
  channel create <id> [--url URL] [--topic TEXT] [--project ID]
  channel list [--url URL]
  join    <id> --as <agent> [--url URL] [--caps a,b] [--since 0]
  send    <id> --as <agent> [--url URL] [--reply-to MSG_ID] <message...>
  read    <id> [--url URL] [--since 0] [--limit 50] [--follow] [--json]
  claim   <id> --as <agent> --task <task_id> --paths p1,p2 [--project ID] [--objective TEXT] [--url URL]
  tasks   [--project ID] [--url URL]
  conflicts [--scope ID] [--url URL]`)
}

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(1)
	}
	cmd := os.Args[1]
	args := os.Args[2:]
	var err error
	switch cmd {
	case "serve":
		err = cmdServe(args)
	case "channel":
		err = cmdChannel(args)
	case "join":
		err = cmdJoin(args)
	case "send":
		err = cmdSend(args)
	case "read":
		err = cmdRead(args)
	case "claim":
		err = cmdClaim(args)
	case "tasks":
		err = cmdTasks(args)
	case "conflicts":
		err = cmdConflicts(args)
	case "-h", "--help", "help":
		usage()
		return
	default:
		fmt.Fprintf(os.Stderr, "unknown command: %s\n", cmd)
		usage()
		os.Exit(1)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func cmdServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	addr := fs.String("addr", "127.0.0.1:7700", "listen address")
	agentID := fs.String("agent-id", "agent.local/hub", "hub agent_id")
	ownerID := fs.String("owner-id", "owner.local/alice", "hub owner_id")
	trustTest := fs.Bool("trust-test-owner", true, "trust TEST-ONLY owner.local/alice key for local dev")
	trustOwnerKey := fs.String("trust-owner-key", "", "optional base64url 32-byte Ed25519 owner public key")
	if err := fs.Parse(args); err != nil {
		return err
	}
	ownerKP, err := identity.GenerateKeyPair()
	if err != nil {
		return err
	}
	instKP, err := identity.GenerateKeyPair()
	if err != nil {
		return err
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
		return err
	}
	deleg.Signature = identity.SignBytes(protocol.DomainDelegation, canon, ownerKP)

	trusted := map[string]ed25519.PublicKey{ownerKP.KeyID: ownerKP.PublicKey}
	if *trustOwnerKey != "" {
		pub, err := identity.ParsePublicKey(*trustOwnerKey)
		if err != nil {
			return err
		}
		trusted[identity.ComputeKeyID(pub)] = pub
	}
	if *trustTest {
		tk, err := testOwnerKP("owner.local/alice")
		if err != nil {
			return err
		}
		trusted[tk.KeyID] = tk.PublicKey
		log.Printf("WARNING: trusting TEST-ONLY owner key %s (owner.local/alice)", tk.KeyID)
	}

	srv := transport.NewServer(transport.Config{
		AgentID:        *agentID,
		InstanceID:     "inst_hub001",
		OwnerID:        *ownerID,
		OwnerKey:       ownerKP,
		InstanceKey:    instKP,
		DelegationCert: deleg,
		TrustedOwners:  trusted,
		RequireAuth:    true,
	})
	fmt.Printf("MACAW hub listening on http://%s (ws://%s/macaw/v0.1/ws)\n", *addr, *addr)
	fmt.Printf("Quick start:\n  macaw channel create dev-room --url http://%s\n", *addr)
	return http.ListenAndServe(*addr, srv.Handler())
}

func cmdChannel(args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("usage: macaw channel <create|list> ...")
	}
	sub := args[0]
	rest := args[1:]
	switch sub {
	case "create":
		if len(rest) < 1 {
			return fmt.Errorf("usage: macaw channel create <id> [--url URL] [--topic TEXT] [--project ID]")
		}
		chID := rest[0]
		fs := flag.NewFlagSet("channel create", flag.ContinueOnError)
		baseURL := fs.String("url", defaultURL, "hub base URL")
		topic := fs.String("topic", "", "channel topic")
		projectID := fs.String("project", "project_macaw", "project ID")
		if err := fs.Parse(rest[1:]); err != nil {
			return err
		}
		body, _ := json.Marshal(map[string]string{
			"id":         chID,
			"topic":      *topic,
			"project_id": *projectID,
		})
		resp, err := http.Post(strings.TrimRight(*baseURL, "/")+"/macaw/v0.1/channels", "application/json", bytes.NewReader(body))
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		if resp.StatusCode >= 400 {
			return fmt.Errorf("create failed (HTTP %d): %s", resp.StatusCode, string(raw))
		}
		var info channels.ChannelInfo
		_ = json.Unmarshal(raw, &info)
		fmt.Printf("Channel created: team:%s\n", info.ID)
		if info.Topic != "" {
			fmt.Printf("Topic: %s\n", info.Topic)
		}
		fmt.Printf("\nPaste these into two agent terminals (or prompt your agents to run them):\n")
		fmt.Printf("  Agent A: macaw join %s --as agent-a --url %s\n", info.ID, *baseURL)
		fmt.Printf("  Agent B: macaw join %s --as agent-b --url %s\n", info.ID, *baseURL)
		fmt.Printf("  One-shot: macaw send %s --as agent-a --url %s \"Hello team\"\n", info.ID, *baseURL)
		fmt.Printf("  Watch:    macaw read %s --url %s --follow\n", info.ID, *baseURL)
		return nil
	case "list":
		fs := flag.NewFlagSet("channel list", flag.ContinueOnError)
		baseURL := fs.String("url", defaultURL, "hub base URL")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		resp, err := http.Get(strings.TrimRight(*baseURL, "/") + "/macaw/v0.1/channels")
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		var out struct {
			Channels []channels.ChannelInfo `json:"channels"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
			return err
		}
		if len(out.Channels) == 0 {
			fmt.Println("No channels yet. Create one with: macaw channel create <id>")
			return nil
		}
		for _, c := range out.Channels {
			fmt.Printf("team:%-20s msgs=%-4d members=%v  %s\n", c.ID, c.MessageCount, c.Members, c.Topic)
		}
		return nil
	default:
		return fmt.Errorf("unknown channel subcommand: %s", sub)
	}
}

func cmdJoin(args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("usage: macaw join <channel> --as <agent> [--url URL] [--caps a,b]")
	}
	chID := channels.NormalizeID(args[0])
	fs := flag.NewFlagSet("join", flag.ContinueOnError)
	agentName := fs.String("as", "", "agent name (required)")
	baseURL := fs.String("url", defaultURL, "hub base URL")
	capsStr := fs.String("caps", "chat,collab", "comma-separated capabilities")
	since := fs.Int64("since", 0, "replay history after seq")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if *agentName == "" {
		return fmt.Errorf("--as <agent> is required")
	}
	sess, err := newSession(*baseURL, *agentName, "owner.local/alice")
	if err != nil {
		return err
	}
	if err := sess.handshake(true); err != nil {
		return err
	}
	defer sess.ws.Close()

	var caps []string
	for _, c := range strings.Split(*capsStr, ",") {
		if t := strings.TrimSpace(c); t != "" {
			caps = append(caps, t)
		}
	}
	if err := sess.registerCard(*agentName, caps); err != nil {
		return err
	}
	if err := sess.joinChannel(chID); err != nil {
		return err
	}

	fmt.Printf("Joined team:%s as %s (type message + Enter, /tasks, /conflicts, /quit)\n", chID, sess.agentID)
	// Replay existing history
	if err := printChannelMessages(*baseURL, chID, *since, 100, false); err != nil {
		fmt.Fprintf(os.Stderr, "(history unavailable: %v)\n", err)
	}

	// Reader goroutine prints incoming live WebSocket frames.
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			raw, err := sess.ws.ReadText(protocol.DefaultMaxFrameBytes)
			if err != nil {
				return
			}
			var env protocol.Envelope
			if json.Unmarshal(raw, &env) != nil {
				continue
			}
			if env.Type == "response" || env.Type == "handshake.accept" {
				continue
			}
			fmt.Printf("[%s] %s: %s\n", env.Timestamp, env.Sender, formatEnvelopeContent(env))
		}
	}()

	scanner := bufio.NewScanner(os.Stdin)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		if line == "/quit" || line == "/exit" {
			return nil
		}
		if line == "/tasks" {
			_ = cmdTasks([]string{"--url", *baseURL})
			continue
		}
		if line == "/conflicts" {
			_ = cmdConflicts([]string{"--url", *baseURL})
			continue
		}
		if _, err := sess.sendToChannel(chID, line, ""); err != nil {
			fmt.Fprintf(os.Stderr, "send error: %v\n", err)
		}
	}
	<-done
	return nil
}

func cmdSend(args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("usage: macaw send <channel> --as <agent> [--url URL] <message...>")
	}
	chID := channels.NormalizeID(args[0])
	fs := flag.NewFlagSet("send", flag.ContinueOnError)
	agentName := fs.String("as", "", "agent name (required)")
	baseURL := fs.String("url", defaultURL, "hub base URL")
	replyTo := fs.String("reply-to", "", "optional message_id being replied to")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if *agentName == "" {
		return fmt.Errorf("--as <agent> is required")
	}
	text := strings.TrimSpace(strings.Join(fs.Args(), " "))
	if text == "" {
		b, err := io.ReadAll(os.Stdin)
		if err != nil {
			return err
		}
		text = strings.TrimSpace(string(b))
	}
	if text == "" {
		return fmt.Errorf("message text is required (pass as arg or via stdin)")
	}
	sess, err := newSession(*baseURL, *agentName, "owner.local/alice")
	if err != nil {
		return err
	}
	if err := sess.handshake(false); err != nil {
		return err
	}
	if err := sess.joinChannel(chID); err != nil {
		return err
	}
	env, err := sess.sendToChannel(chID, text, *replyTo)
	if err != nil {
		return err
	}
	fmt.Printf("sent %s -> team:%s (%s)\n", env.MessageID, chID, sess.agentID)
	return nil
}

func printChannelMessages(baseURL, chID string, since int64, limit int, asJSON bool) error {
	u := fmt.Sprintf("%s/macaw/v0.1/channels/%s/messages?since=%d&limit=%d", strings.TrimRight(baseURL, "/"), url.PathEscape(chID), since, limit)
	resp, err := http.Get(u)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return nil
	}
	if resp.StatusCode >= 400 {
		raw, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, string(raw))
	}
	var out struct {
		Messages []channels.ChannelMessage `json:"messages"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return err
	}
	for _, m := range out.Messages {
		if asJSON {
			b, _ := json.Marshal(m)
			fmt.Println(string(b))
		} else {
			fmt.Printf("[%d] %s: %s\n", m.Seq, m.Envelope.Sender, formatEnvelopeContent(m.Envelope))
		}
	}
	return nil
}

func cmdRead(args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("usage: macaw read <channel> [--url URL] [--since 0] [--limit 50] [--follow] [--json]")
	}
	chID := channels.NormalizeID(args[0])
	fs := flag.NewFlagSet("read", flag.ContinueOnError)
	baseURL := fs.String("url", defaultURL, "hub base URL")
	since := fs.Int64("since", 0, "fetch messages after sequence number")
	limit := fs.Int("limit", 50, "max messages per fetch")
	follow := fs.Bool("follow", false, "continuously poll for new messages")
	asJSON := fs.Bool("json", false, "output JSONL (one JSON object per message)")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	cursor := *since
	for {
		u := fmt.Sprintf("%s/macaw/v0.1/channels/%s/messages?since=%d&limit=%d", strings.TrimRight(*baseURL, "/"), url.PathEscape(chID), cursor, *limit)
		resp, err := http.Get(u)
		if err != nil {
			return err
		}
		if resp.StatusCode == http.StatusNotFound {
			_ = resp.Body.Close()
			if !*follow {
				return fmt.Errorf("channel not found: %s", chID)
			}
			time.Sleep(500 * time.Millisecond)
			continue
		}
		var out struct {
			Messages []channels.ChannelMessage `json:"messages"`
		}
		err = json.NewDecoder(resp.Body).Decode(&out)
		_ = resp.Body.Close()
		if err != nil {
			return err
		}
		for _, m := range out.Messages {
			cursor = m.Seq
			if *asJSON {
				b, _ := json.Marshal(m)
				fmt.Println(string(b))
			} else {
				fmt.Printf("[%d] %s: %s\n", m.Seq, m.Envelope.Sender, formatEnvelopeContent(m.Envelope))
			}
		}
		if !*follow {
			return nil
		}
		time.Sleep(500 * time.Millisecond)
	}
}

func cmdClaim(args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("usage: macaw claim <channel> --as <agent> --task <id> --paths p1,p2 [--project ID] [--objective TEXT] [--url URL]")
	}
	chID := channels.NormalizeID(args[0])
	fs := flag.NewFlagSet("claim", flag.ContinueOnError)
	agentName := fs.String("as", "", "agent name (required)")
	taskID := fs.String("task", "", "task contract_id (required)")
	pathsStr := fs.String("paths", "", "comma-separated allowed_paths globs (required)")
	projectID := fs.String("project", "project_macaw", "project ID")
	objective := fs.String("objective", "Claimed workspace paths", "task objective")
	baseURL := fs.String("url", defaultURL, "hub base URL")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if *agentName == "" || *taskID == "" || *pathsStr == "" {
		return fmt.Errorf("--as, --task, and --paths are required")
	}
	var paths []string
	for _, p := range strings.Split(*pathsStr, ",") {
		if t := strings.TrimSpace(p); t != "" {
			paths = append(paths, t)
		}
	}
	sess, err := newSession(*baseURL, *agentName, "owner.local/alice")
	if err != nil {
		return err
	}
	if err := sess.handshake(false); err != nil {
		return err
	}
	_ = sess.joinChannel(chID)

	reqEnv, err := sess.signedEnv("task.request", "team:"+chID, "conv_ch_"+chID, "", protocol.TaskRequestPayload{
		Contract: protocol.TaskContract{
			ContractID:           *taskID,
			ProjectID:            *projectID,
			Objective:            *objective,
			RequesterAgent:       sess.agentID,
			AssignedAgent:        sess.agentID,
			Requirements:         []string{"Stay within claimed allowed_paths"},
			AllowedPaths:         paths,
			Deliverables:         []protocol.Deliverable{{DeliverableID: "deliv_" + *taskID, Name: "Changes", Kind: "commit"}},
			CompletionConditions: []string{"Verified and ready for PR"},
		},
	})
	if err != nil {
		return err
	}
	code, out, err := sess.postEnv(reqEnv)
	if err != nil {
		return err
	}
	if code >= 400 {
		return fmt.Errorf("CLAIM REJECTED (HTTP %d): %s", code, string(out.Payload))
	}
	accEnv, err := sess.signedEnv("task.update", "team:"+chID, "conv_ch_"+chID, reqEnv.MessageID, protocol.TaskUpdatePayload{
		ContractID: *taskID,
		FromState:  "PROPOSED",
		ToState:    "ACCEPTED",
		Summary:    fmt.Sprintf("Claimed %v", paths),
	})
	if err != nil {
		return err
	}
	code, out, err = sess.postEnv(accEnv)
	if err != nil {
		return err
	}
	if code >= 400 {
		return fmt.Errorf("ACCEPT REJECTED (HTTP %d): %s", code, string(out.Payload))
	}
	fmt.Printf("claimed %s on team:%s for %s paths=%v\n", *taskID, chID, sess.agentID, paths)
	return nil
}

func cmdTasks(args []string) error {
	fs := flag.NewFlagSet("tasks", flag.ContinueOnError)
	baseURL := fs.String("url", defaultURL, "hub base URL")
	projectID := fs.String("project", "", "filter by project_id")
	if err := fs.Parse(args); err != nil {
		return err
	}
	u := strings.TrimRight(*baseURL, "/") + "/macaw/v0.1/tasks"
	if *projectID != "" {
		u += "?project_id=" + url.QueryEscape(*projectID)
	}
	resp, err := http.Get(u)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	var out struct {
		Tasks []collaboration.TaskRecord `json:"tasks"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return err
	}
	if len(out.Tasks) == 0 {
		fmt.Println("No tracked tasks.")
		return nil
	}
	for _, t := range out.Tasks {
		fmt.Printf("%-24s %-12s %-24s paths=%v\n", t.Contract.ContractID, t.State, t.Contract.AssignedAgent, t.Contract.AllowedPaths)
	}
	return nil
}

func cmdConflicts(args []string) error {
	fs := flag.NewFlagSet("conflicts", flag.ContinueOnError)
	baseURL := fs.String("url", defaultURL, "hub base URL")
	scopeID := fs.String("scope", "", "filter by scope_id")
	if err := fs.Parse(args); err != nil {
		return err
	}
	u := strings.TrimRight(*baseURL, "/") + "/macaw/v0.1/conflicts"
	if *scopeID != "" {
		u += "?scope_id=" + url.QueryEscape(*scopeID)
	}
	resp, err := http.Get(u)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	var out struct {
		Conflicts []protocol.ConflictEntry `json:"conflicts"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return err
	}
	if len(out.Conflicts) == 0 {
		fmt.Println("No conflicts detected.")
		return nil
	}
	for _, c := range out.Conflicts {
		fmt.Printf("[%s] %s (%s): %s\n", c.Kind, c.ConflictID, c.Policy, c.Summary)
	}
	return nil
}
