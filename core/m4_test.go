package core_test

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/itsjustayush/MACAW/core/identity"
	"github.com/itsjustayush/MACAW/core/protocol"
)

func TestM4ContextSyncSnapshotDeltaTombstoneAndConflict(t *testing.T) {
	ts, _, _, devKP, resKP, devCert, resCert := setupTestServer(t)

	// Handshake both agents
	if r, _ := postEnvelope(t, ts.URL, makeHello(t, "agent.local/developer", "inst_dev001", devKP, devCert)); r.StatusCode != http.StatusOK {
		t.Fatal("dev handshake failed")
	}
	if r, _ := postEnvelope(t, ts.URL, makeHello(t, "agent.local/researcher", "inst_res001", resKP, resCert)); r.StatusCode != http.StatusOK {
		t.Fatal("res handshake failed")
	}

	sendSync := func(msgID, sender, inst string, kp *identity.KeyPair, rec protocol.ContextRecord) (*http.Response, protocol.Envelope) {
		pb, _ := json.Marshal(protocol.ContextSyncPayload{
			SpaceID:  "ctx_veyro",
			SyncMode: "delta",
			Cursor:   "cur_000000",
			Records:  []protocol.ContextRecord{rec},
		})
		env := protocol.Envelope{
			Protocol:       "macaw",
			Version:        "0.1",
			MessageID:      msgID,
			IdempotencyKey: msgID,
			Type:           "context.sync",
			Sender:         sender,
			SenderInstance: inst,
			Recipient:      "agent.local/hub",
			ConversationID: "conv_ctx",
			Timestamp:      "2026-12-30T08:00:00Z",
			Payload:        pb,
		}
		_ = identity.SignEnvelope(&env, kp)
		return postEnvelope(t, ts.URL, env)
	}

	// 1. Put initial record v1
	body1 := json.RawMessage(`{"decision":"SQLite WAL"}`)
	hash1 := identity.SHA256Prefixed(body1)
	rec1 := protocol.ContextRecord{
		RecordID:       "rec_1",
		SpaceID:        "ctx_veyro",
		Key:            "arch/storage",
		Version:        1,
		Op:             "put",
		Content:        body1,
		ContentHash:    hash1,
		ConflictPolicy: "human_mediated",
		Retention:      "project",
		SourceAgent:    "agent.local/developer",
		SourceInstance: "inst_dev001",
		HLC:            protocol.HLC{WallMS: 1000, Logical: 0, NodeID: "inst_dev001"},
		Timestamp:      "2026-12-30T08:00:00Z",
	}
	r1, o1 := sendSync("msg_c1", "agent.local/developer", "inst_dev001", devKP, rec1)
	if r1.StatusCode != http.StatusOK || !strings.Contains(string(o1.Payload), `"cur_000001"`) {
		t.Fatalf("put v1 failed: %d %s", r1.StatusCode, string(o1.Payload))
	}

	// 2. Tampered content_hash MUST be rejected
	badRec := rec1
	badRec.RecordID = "rec_bad"
	badRec.ContentHash = identity.SHA256Prefixed([]byte("wrong"))
	rBad, _ := sendSync("msg_cbad", "agent.local/developer", "inst_dev001", devKP, badRec)
	if rBad.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 on bad content_hash, got %d", rBad.StatusCode)
	}

	// 3. Concurrent write without descending prev_hash -> context_divergence conflict recorded
	body2 := json.RawMessage(`{"decision":"BadgerDB"}`)
	rec2 := protocol.ContextRecord{
		RecordID:       "rec_2",
		SpaceID:        "ctx_veyro",
		Key:            "arch/storage",
		Version:        2,
		PrevHashes:     []string{},
		Op:             "put",
		Content:        body2,
		ContentHash:    identity.SHA256Prefixed(body2),
		ConflictPolicy: "human_mediated",
		Retention:      "project",
		SourceAgent:    "agent.local/researcher",
		SourceInstance: "inst_res001",
		HLC:            protocol.HLC{WallMS: 2000, Logical: 0, NodeID: "inst_res001"},
		Timestamp:      "2026-12-30T08:01:00Z",
	}
	r2, o2 := sendSync("msg_c2", "agent.local/researcher", "inst_res001", resKP, rec2)
	if r2.StatusCode != http.StatusOK || !strings.Contains(string(o2.Payload), `"context_divergence"`) {
		t.Fatalf("expected context_divergence conflict, got %d %s", r2.StatusCode, string(o2.Payload))
	}

	// 4. Snapshot MUST preserve rec_1 (human_mediated does not silently overwrite)
	snapResp, err := http.Get(ts.URL + "/macaw/v0.1/context?space_id=ctx_veyro&mode=snapshot")
	if err != nil {
		t.Fatal(err)
	}
	defer snapResp.Body.Close()
	var snap protocol.ContextSyncPayload
	_ = json.NewDecoder(snapResp.Body).Decode(&snap)
	if len(snap.Records) != 1 || string(snap.Records[0].Content) != `{"decision":"SQLite WAL"}` || snap.SnapshotHash == "" {
		t.Fatalf("snapshot unexpected: %+v", snap)
	}

	// 5. Delta since cur_000001 returns only rec_2
	deltaResp, err := http.Get(ts.URL + "/macaw/v0.1/context?space_id=ctx_veyro&mode=delta&since_cursor=cur_000001")
	if err != nil {
		t.Fatal(err)
	}
	defer deltaResp.Body.Close()
	var delta protocol.ContextSyncPayload
	_ = json.NewDecoder(deltaResp.Body).Decode(&delta)
	if len(delta.Records) != 1 || delta.Records[0].RecordID != "rec_2" {
		t.Fatalf("delta unexpected: %+v", delta)
	}

	// 6. Descendant tombstone delete clears mutable content
	tombstone := protocol.ContextRecord{
		RecordID:       "rec_3",
		SpaceID:        "ctx_veyro",
		Key:            "arch/storage",
		Version:        3,
		PrevHashes:     []string{hash1},
		Op:             "delete",
		ContentHash:    identity.SHA256Prefixed(nil),
		ConflictPolicy: "human_mediated",
		Retention:      "project",
		SourceAgent:    "agent.local/developer",
		SourceInstance: "inst_dev001",
		HLC:            protocol.HLC{WallMS: 3000, Logical: 0, NodeID: "inst_dev001"},
		Timestamp:      "2026-12-30T08:02:00Z",
	}
	r3, _ := sendSync("msg_c3", "agent.local/developer", "inst_dev001", devKP, tombstone)
	if r3.StatusCode != http.StatusOK {
		t.Fatalf("tombstone delete failed: %d", r3.StatusCode)
	}
	snapResp2, err := http.Get(ts.URL + "/macaw/v0.1/context?space_id=ctx_veyro&mode=snapshot")
	if err != nil {
		t.Fatal(err)
	}
	defer snapResp2.Body.Close()
	var snap2 protocol.ContextSyncPayload
	_ = json.NewDecoder(snapResp2.Body).Decode(&snap2)
	if len(snap2.Records) != 1 || snap2.Records[0].Op != "delete" || len(snap2.Records[0].Content) != 0 {
		t.Fatalf("expected purged tombstone in snapshot, got %+v", snap2.Records)
	}
}

func TestM4TaskAllowedPathsOverlapConflict(t *testing.T) {
	ts, _, _, devKP, resKP, devCert, resCert := setupTestServer(t)

	if r, _ := postEnvelope(t, ts.URL, makeHello(t, "agent.local/developer", "inst_dev001", devKP, devCert)); r.StatusCode != http.StatusOK {
		t.Fatal("dev handshake failed")
	}
	if r, _ := postEnvelope(t, ts.URL, makeHello(t, "agent.local/researcher", "inst_res001", resKP, resCert)); r.StatusCode != http.StatusOK {
		t.Fatal("res handshake failed")
	}

	propose := func(msgID, contractID, assignee string, paths []string, kp *identity.KeyPair, sender, inst string) (*http.Response, protocol.Envelope) {
		pb, _ := json.Marshal(protocol.TaskRequestPayload{
			Contract: protocol.TaskContract{
				ContractID:           contractID,
				ProjectID:            "project_macaw",
				Objective:            "Edit " + strings.Join(paths, ","),
				RequesterAgent:       sender,
				AssignedAgent:        assignee,
				Requirements:         []string{"Stay inside allowed_paths"},
				AllowedPaths:         paths,
				Deliverables:         []protocol.Deliverable{{DeliverableID: "d1", Name: "PR", Kind: "commit"}},
				CompletionConditions: []string{"Tests green"},
			},
		})
		env := protocol.Envelope{
			Protocol:       "macaw",
			Version:        "0.1",
			MessageID:      msgID,
			IdempotencyKey: msgID,
			Type:           "task.request",
			Sender:         sender,
			SenderInstance: inst,
			Recipient:      assignee,
			ConversationID: "conv_tasks",
			ProjectID:      strPtr("project_macaw"),
			Timestamp:      "2026-12-30T08:00:00Z",
			Payload:        pb,
		}
		_ = identity.SignEnvelope(&env, kp)
		return postEnvelope(t, ts.URL, env)
	}

	// 1. Developer proposes & accepts core/identity/**
	if r, o := propose("msg_t1", "task_core", "agent.local/developer", []string{"core/identity/**"}, devKP, "agent.local/developer", "inst_dev001"); r.StatusCode != http.StatusOK {
		t.Fatalf("propose task_core failed: %d %s", r.StatusCode, string(o.Payload))
	}
	accept := protocol.Envelope{
		Protocol:       "macaw",
		Version:        "0.1",
		MessageID:      "msg_t1_acc",
		IdempotencyKey: "msg_t1_acc",
		Type:           "task.update",
		Sender:         "agent.local/developer",
		SenderInstance: "inst_dev001",
		Recipient:      "agent.local/hub",
		ConversationID: "conv_tasks",
		Timestamp:      "2026-12-30T08:01:00Z",
		Payload:        json.RawMessage(`{"contract_id":"task_core","from_state":"PROPOSED","to_state":"ACCEPTED"}`),
	}
	_ = identity.SignEnvelope(&accept, devKP)
	if r, o := postEnvelope(t, ts.URL, accept); r.StatusCode != http.StatusOK {
		t.Fatalf("accept task_core failed: %d %s", r.StatusCode, string(o.Payload))
	}

	// 2. Researcher tries to claim overlapping core/** -> MUST return 409 CONFLICT_DETECTED
	rConflict, oConflict := propose("msg_t2", "task_overlap", "agent.local/researcher", []string{"core/**"}, resKP, "agent.local/researcher", "inst_res001")
	if rConflict.StatusCode != http.StatusConflict || !strings.Contains(string(oConflict.Payload), protocol.ErrConflictDetected) {
		t.Fatalf("expected 409 CONFLICT_DETECTED, got %d %s", rConflict.StatusCode, string(oConflict.Payload))
	}

	// 3. Researcher claims disjoint sdk/javascript/** -> MUST succeed
	rOK, oOK := propose("msg_t3", "task_js_sdk", "agent.local/researcher", []string{"sdk/javascript/**"}, resKP, "agent.local/researcher", "inst_res001")
	if rOK.StatusCode != http.StatusOK {
		t.Fatalf("expected disjoint task_js_sdk to succeed, got %d %s", rOK.StatusCode, string(oOK.Payload))
	}

	// 4. Verify /macaw/v0.1/conflicts lists the path_overlap conflict
	cResp, err := http.Get(ts.URL + "/macaw/v0.1/conflicts?scope_id=project_macaw")
	if err != nil {
		t.Fatal(err)
	}
	defer cResp.Body.Close()
	var cBody struct {
		Conflicts []protocol.ConflictEntry `json:"conflicts"`
	}
	_ = json.NewDecoder(cResp.Body).Decode(&cBody)
	if len(cBody.Conflicts) != 1 || cBody.Conflicts[0].Kind != "path_overlap" {
		t.Fatalf("expected 1 path_overlap conflict, got %+v", cBody.Conflicts)
	}
}

func strPtr(s string) *string { return &s }
