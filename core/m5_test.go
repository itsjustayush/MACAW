package core_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/itsjustayush/MACAW/core/identity"
	"github.com/itsjustayush/MACAW/core/protocol"
	"github.com/itsjustayush/MACAW/core/storage"
	"github.com/itsjustayush/MACAW/core/transport"
	"github.com/itsjustayush/MACAW/core/workgraph"
)

func TestM5KeyFileAndWALRestartPersistence(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "owner.key")

	ownerKP, err := identity.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := identity.SaveKeyFile(keyPath, "owner", "owner.local/ayush", "", ownerKP); err != nil {
		t.Fatal(err)
	}
	kf, loadedKP, err := identity.LoadKeyFile(keyPath)
	if err != nil || kf.OwnerID != "owner.local/ayush" || loadedKP.KeyID != ownerKP.KeyID {
		t.Fatalf("keyfile roundtrip mismatch: %v %+v", err, kf)
	}

	now := time.Date(2026, 12, 30, 9, 0, 0, 0, time.UTC)
	hubKP, _ := identity.GenerateKeyPair()
	devKP, _ := identity.GenerateKeyPair()
	resKP, _ := identity.GenerateKeyPair()
	makeCert := func(id, agent, inst string, kp *identity.KeyPair) *protocol.DelegationCert {
		c := &protocol.DelegationCert{
			CertType: "macaw.delegation", Version: "0.1", CertID: id,
			OwnerID: "owner.local/ayush", OwnerKeyID: ownerKP.KeyID,
			AgentID: agent, InstanceID: inst,
			InstancePublicKey: kp.PubB64URL, InstanceKeyID: kp.KeyID,
			IssuedAt: now.Add(-time.Hour).Format(time.RFC3339), ExpiresAt: now.Add(24 * time.Hour).Format(time.RFC3339),
			AllowedScopes: []string{"*"},
		}
		canon, _ := identity.CanonicalizeWithoutSignature(c)
		c.Signature = identity.SignBytes(protocol.DomainDelegation, canon, ownerKP)
		return c
	}

	dataDir := filepath.Join(dir, "wal")
	wal1, err := storage.OpenWAL(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	srv1 := transport.NewServer(transport.Config{
		AgentID: "agent.local/hub", InstanceID: "inst_hub001", OwnerID: "owner.local/ayush",
		OwnerKey: ownerKP, InstanceKey: hubKP, DelegationCert: makeCert("c_hub", "agent.local/hub", "inst_hub001", hubKP),
		RequireAuth: true, Store: wal1, NowFn: func() time.Time { return now },
	})
	ts1 := httptest.NewServer(srv1.Handler())

	// Handshake, create channel, send message, claim compiler/**
	if r, _ := postEnvelope(t, ts1.URL, makeHello(t, "agent.local/developer", "inst_dev001", devKP, makeCert("c_dev", "agent.local/developer", "inst_dev001", devKP))); r.StatusCode != http.StatusOK {
		t.Fatal("dev handshake failed")
	}
	chBody, _ := json.Marshal(map[string]string{"id": "veyro", "topic": "Veyro split", "project_id": "project_veyro"})
	cr, err := http.Post(ts1.URL+"/macaw/v0.1/channels", "application/json", bytes.NewReader(chBody))
	if err != nil || cr.StatusCode != http.StatusCreated {
		t.Fatalf("create channel failed: %v", err)
	}
	cr.Body.Close()

	msg := protocol.Envelope{
		Protocol: "macaw", Version: "0.1", MessageID: "msg_persist_1", IdempotencyKey: "idem_persist_1",
		Type: "message", Sender: "agent.local/developer", SenderInstance: "inst_dev001",
		Recipient: "team:veyro", ConversationID: "conv_ch_veyro", Timestamp: now.Format(time.RFC3339),
		Payload: json.RawMessage(`{"content":"persistent message"}`),
	}
	_ = identity.SignEnvelope(&msg, devKP)
	if r, _ := postEnvelope(t, ts1.URL, msg); r.StatusCode != http.StatusOK {
		t.Fatal("send failed")
	}

	// Propose & accept task claiming compiler/**
	pb, _ := json.Marshal(protocol.TaskRequestPayload{
		Contract: protocol.TaskContract{
			ContractID: "t_compiler", ProjectID: "project_veyro", Objective: "Build lexer",
			RequesterAgent: "agent.local/developer", AssignedAgent: "agent.local/developer",
			Requirements: []string{"Lexer"}, AllowedPaths: []string{"compiler/**"},
			Deliverables: []protocol.Deliverable{{DeliverableID: "d_lex", Name: "Lexer", Kind: "commit"}},
			CompletionConditions: []string{"Tests pass"},
		},
	})
	treq := protocol.Envelope{
		Protocol: "macaw", Version: "0.1", MessageID: "msg_tr_1", IdempotencyKey: "idem_tr_1",
		Type: "task.request", Sender: "agent.local/developer", SenderInstance: "inst_dev001",
		Recipient: "team:veyro", ConversationID: "conv_ch_veyro", Timestamp: now.Format(time.RFC3339),
		Payload: pb,
	}
	_ = identity.SignEnvelope(&treq, devKP)
	if r, _ := postEnvelope(t, ts1.URL, treq); r.StatusCode != http.StatusOK {
		t.Fatal("task.request failed")
	}
	tacc := protocol.Envelope{
		Protocol: "macaw", Version: "0.1", MessageID: "msg_ta_1", IdempotencyKey: "idem_ta_1",
		Type: "task.update", Sender: "agent.local/developer", SenderInstance: "inst_dev001",
		Recipient: "team:veyro", ConversationID: "conv_ch_veyro", Timestamp: now.Format(time.RFC3339),
		Payload: json.RawMessage(`{"contract_id":"t_compiler","from_state":"PROPOSED","to_state":"ACCEPTED"}`),
	}
	_ = identity.SignEnvelope(&tacc, devKP)
	if r, _ := postEnvelope(t, ts1.URL, tacc); r.StatusCode != http.StatusOK {
		t.Fatal("task.update accept failed")
	}

	// Simulate crash/restart
	ts1.Close()
	_ = wal1.Close()

	wal2, err := storage.OpenWAL(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	defer wal2.Close()
	srv2 := transport.NewServer(transport.Config{
		AgentID: "agent.local/hub", InstanceID: "inst_hub001", OwnerID: "owner.local/ayush",
		OwnerKey: ownerKP, InstanceKey: hubKP, DelegationCert: makeCert("c_hub2", "agent.local/hub", "inst_hub001", hubKP),
		RequireAuth: true, Store: wal2, NowFn: func() time.Time { return now },
	})
	ts2 := httptest.NewServer(srv2.Handler())
	defer ts2.Close()

	// Verify channel message survived restart
	mr, err := http.Get(ts2.URL + "/macaw/v0.1/channels/veyro/messages?since=0")
	if err != nil {
		t.Fatal(err)
	}
	defer mr.Body.Close()
	var mBody struct {
		Messages []json.RawMessage `json:"messages"`
	}
	_ = json.NewDecoder(mr.Body).Decode(&mBody)
	if len(mBody.Messages) != 3 || !strings.Contains(string(mBody.Messages[0]), "persistent message") {
		t.Fatalf("expected 3 persisted channel messages after restart, got %+v", mBody.Messages)
	}

	// Verify active path lock survived restart (res claiming compiler/ast.go -> 409 CONFLICT_DETECTED)
	if r, _ := postEnvelope(t, ts2.URL, makeHello(t, "agent.local/researcher", "inst_res001", resKP, makeCert("c_res", "agent.local/researcher", "inst_res001", resKP))); r.StatusCode != http.StatusOK {
		t.Fatal("res handshake failed")
	}
	pb2, _ := json.Marshal(protocol.TaskRequestPayload{
		Contract: protocol.TaskContract{
			ContractID: "t_conflict", ProjectID: "project_veyro", Objective: "Overlap",
			RequesterAgent: "agent.local/researcher", AssignedAgent: "agent.local/researcher",
			Requirements: []string{"Overlap"}, AllowedPaths: []string{"compiler/ast.go"},
			Deliverables: []protocol.Deliverable{{DeliverableID: "d_ov", Name: "AST", Kind: "commit"}},
			CompletionConditions: []string{"Done"},
		},
	})
	tov := protocol.Envelope{
		Protocol: "macaw", Version: "0.1", MessageID: "msg_tov", IdempotencyKey: "idem_tov",
		Type: "task.request", Sender: "agent.local/researcher", SenderInstance: "inst_res001",
		Recipient: "team:veyro", ConversationID: "conv_ch_veyro", Timestamp: now.Format(time.RFC3339),
		Payload: pb2,
	}
	_ = identity.SignEnvelope(&tov, resKP)
	rCov, oCov := postEnvelope(t, ts2.URL, tov)
	if rCov.StatusCode != http.StatusConflict || !strings.Contains(string(oCov.Payload), protocol.ErrConflictDetected) {
		t.Fatalf("expected persisted lock CONFLICT_DETECTED after restart, got %d %s", rCov.StatusCode, string(oCov.Payload))
	}

	// Verify Work Graph projection includes project, task, deliverable, and conflict
	gr, err := http.Get(ts2.URL + "/macaw/v0.1/graph?project_id=project_veyro")
	if err != nil {
		t.Fatal(err)
	}
	defer gr.Body.Close()
	var graph workgraph.Graph
	_ = json.NewDecoder(gr.Body).Decode(&graph)
	if len(graph.Nodes) < 4 {
		t.Fatalf("expected >=4 Work Graph nodes, got %+v", graph.Nodes)
	}

	// Resolve conflict via API & confirm status updated
	cResp, err := http.Get(ts2.URL + "/macaw/v0.1/conflicts?scope_id=project_veyro")
	if err != nil {
		t.Fatal(err)
	}
	defer cResp.Body.Close()
	var cList struct {
		Conflicts []protocol.ConflictEntry `json:"conflicts"`
	}
	_ = json.NewDecoder(cResp.Body).Decode(&cList)
	if len(cList.Conflicts) != 1 {
		t.Fatalf("expected 1 conflict, got %+v", cList.Conflicts)
	}
	cid := cList.Conflicts[0].ConflictID
	resBody, _ := json.Marshal(map[string]string{"resolved_by": "owner.local/ayush", "note": "Freebuff takes docs/"})
	rr, err := http.Post(ts2.URL+"/macaw/v0.1/conflicts/"+cid+"/resolve", "application/json", bytes.NewReader(resBody))
	if err != nil || rr.StatusCode != http.StatusOK {
		t.Fatalf("resolve conflict failed: %v %v", err, rr)
	}
	rr.Body.Close()
}

func TestM5HubBearerAuthAndCapabilityEnforcement(t *testing.T) {
	now := time.Date(2026, 12, 30, 9, 0, 0, 0, time.UTC)
	ownerKP, _ := identity.GenerateKeyPair()
	hubKP, _ := identity.GenerateKeyPair()
	devKP, _ := identity.GenerateKeyPair()
	makeCert := func(id, agent, inst string, kp *identity.KeyPair) *protocol.DelegationCert {
		c := &protocol.DelegationCert{
			CertType: "macaw.delegation", Version: "0.1", CertID: id,
			OwnerID: "owner.local/ayush", OwnerKeyID: ownerKP.KeyID,
			AgentID: agent, InstanceID: inst,
			InstancePublicKey: kp.PubB64URL, InstanceKeyID: kp.KeyID,
			IssuedAt: now.Add(-time.Hour).Format(time.RFC3339), ExpiresAt: now.Add(24 * time.Hour).Format(time.RFC3339),
			AllowedScopes: []string{"*"},
		}
		canon, _ := identity.CanonicalizeWithoutSignature(c)
		c.Signature = identity.SignBytes(protocol.DomainDelegation, canon, ownerKP)
		return c
	}

	srv := transport.NewServer(transport.Config{
		AgentID: "agent.local/hub", InstanceID: "inst_hub001", OwnerID: "owner.local/ayush",
		OwnerKey: ownerKP, InstanceKey: hubKP, DelegationCert: makeCert("ch", "agent.local/hub", "inst_hub001", hubKP),
		RequireAuth: true, HubToken: "super-secret-hub-tok", EnforceCapabilities: true,
		NowFn: func() time.Time { return now },
	})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// Unauthenticated request to /tasks -> 401; /health stays open -> 200
	if r, _ := http.Get(ts.URL + "/macaw/v0.1/health"); r.StatusCode != http.StatusOK {
		t.Fatalf("expected /health open, got %d", r.StatusCode)
	} else {
		r.Body.Close()
	}
	if r, _ := http.Get(ts.URL + "/macaw/v0.1/tasks"); r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 without bearer token, got %d", r.StatusCode)
	} else {
		r.Body.Close()
	}

	// Authenticated handshake
	postAuthed := func(path string, body []byte) (*http.Response, []byte) {
		req, _ := http.NewRequest(http.MethodPost, ts.URL+path, bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer super-secret-hub-tok")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var buf bytes.Buffer
		_, _ = buf.ReadFrom(resp.Body)
		return resp, buf.Bytes()
	}
	hello := makeHello(t, "agent.local/developer", "inst_dev001", devKP, makeCert("cd", "agent.local/developer", "inst_dev001", devKP))
	hb, _ := json.Marshal(hello)
	if r, b := postAuthed("/macaw/v0.1/messages", hb); r.StatusCode != http.StatusOK {
		t.Fatalf("authed handshake failed: %d %s", r.StatusCode, string(b))
	}

	// task.request WITHOUT capability_token_ref -> 403 PERMISSION_DENIED
	proj := "project_veyro"
	pb, _ := json.Marshal(protocol.TaskRequestPayload{
		Contract: protocol.TaskContract{
			ContractID: "t_cap_1", ProjectID: proj, Objective: "Cap check",
			RequesterAgent: "agent.local/developer", AssignedAgent: "agent.local/developer",
			Requirements: []string{"Cap"}, AllowedPaths: []string{"docs/**"},
			Deliverables: []protocol.Deliverable{{DeliverableID: "d1", Name: "Doc", Kind: "document"}},
			CompletionConditions: []string{"Done"},
		},
	})
	treq := protocol.Envelope{
		Protocol: "macaw", Version: "0.1", MessageID: "msg_cap_1", IdempotencyKey: "idem_cap_1",
		Type: "task.request", Sender: "agent.local/developer", SenderInstance: "inst_dev001",
		Recipient: "agent.local/hub", ConversationID: "conv_cap", ProjectID: &proj,
		Timestamp: now.Format(time.RFC3339), Payload: pb,
	}
	_ = identity.SignEnvelope(&treq, devKP)
	tb, _ := json.Marshal(treq)
	if r, b := postAuthed("/macaw/v0.1/messages", tb); r.StatusCode != http.StatusForbidden || !strings.Contains(string(b), protocol.ErrPermissionDenied) {
		t.Fatalf("expected 403 PERMISSION_DENIED, got %d %s", r.StatusCode, string(b))
	}

	// Register Owner-signed capability token granting task.delegate
	tok := protocol.CapabilityToken{
		TokenType: "macaw.capability", Version: "0.1", TokenID: "cap_dev_1",
		IssuerAgent: "agent.local/hub", IssuerKeyID: ownerKP.KeyID,
		SubjectAgent: "agent.local/developer", ProjectID: proj,
		Permissions: []string{"task.delegate"}, Resources: []string{"task:project_veyro/*"},
		IssuedAt: now.Add(-time.Minute).Format(time.RFC3339), ExpiresAt: now.Add(time.Hour).Format(time.RFC3339),
		Delegatable: false,
	}
	tc, _ := identity.CanonicalizeWithoutSignature(tok)
	tok.Signature = identity.SignBytes(protocol.DomainCapability, tc, ownerKP)
	tokBytes, _ := json.Marshal(tok)
	if r, b := postAuthed("/macaw/v0.1/tokens", tokBytes); r.StatusCode != http.StatusCreated {
		t.Fatalf("register token failed: %d %s", r.StatusCode, string(b))
	}

	// Retry task.request WITH capability_token_ref -> 200 OK
	capRef := "cap_dev_1"
	treq.MessageID = "msg_cap_2"
	treq.IdempotencyKey = "idem_cap_2"
	treq.CapabilityTokenRef = &capRef
	_ = identity.SignEnvelope(&treq, devKP)
	tb2, _ := json.Marshal(treq)
	if r, b := postAuthed("/macaw/v0.1/messages", tb2); r.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 with valid capability token, got %d %s", r.StatusCode, string(b))
	}
}
