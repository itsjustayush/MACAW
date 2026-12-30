package contextstore

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/itsjustayush/MACAW/core/identity"
	"github.com/itsjustayush/MACAW/core/protocol"
)

type logEntry struct {
	seq    int64
	cursor string
	record protocol.ContextRecord
}

type space struct {
	entries []logEntry
	seen    map[string]bool // record_id|version|content_hash
	latest  map[string]protocol.ContextRecord
}

// Store manages Shared Context Spaces with HLC ordering, snapshots, deltas, tombstones,
// content-hash verification, and concurrent-write conflict detection.
type Store struct {
	mu        sync.RWMutex
	spaces    map[string]*space
	conflicts []protocol.ConflictEntry
	nowFn     func() time.Time
}

// New creates an in-memory Shared Context Store.
func New() *Store {
	return &Store{
		spaces: make(map[string]*space),
		nowFn:  time.Now,
	}
}

func formatCursor(seq int64) string {
	return fmt.Sprintf("cur_%06d", seq)
}

func parseCursor(cursor string) int64 {
	if cursor == "" {
		return 0
	}
	trimmed := strings.TrimPrefix(cursor, "cur_")
	n, err := strconv.ParseInt(trimmed, 10, 64)
	if err != nil || n < 0 {
		return 0
	}
	return n
}

func (s *Store) getOrCreateSpace(spaceID string) *space {
	sp, ok := s.spaces[spaceID]
	if !ok {
		sp = &space{
			seen:   make(map[string]bool),
			latest: make(map[string]protocol.ContextRecord),
		}
		s.spaces[spaceID] = sp
	}
	return sp
}

// ApplyResult summarizes applying a context.sync batch.
type ApplyResult struct {
	Cursor    string                   `json:"cursor"`
	Applied   int                      `json:"applied"`
	Skipped   int                      `json:"skipped"`
	Conflicts []protocol.ConflictEntry `json:"conflicts,omitempty"`
}

// Apply verifies content hashes, appends records idempotently, handles tombstones,
// and detects concurrent writes when prev_hashes do not descend from the current head.
func (s *Store) Apply(spaceID string, records []protocol.ContextRecord) (ApplyResult, *protocol.ProtocolError) {
	if spaceID == "" {
		return ApplyResult{}, &protocol.ProtocolError{Code: protocol.ErrSchemaInvalid, Message: "missing space_id"}
	}

	// Verify content hashes before mutating state.
	for _, rec := range records {
		if rec.RecordID == "" || rec.Key == "" || rec.Version < 1 || rec.ContentHash == "" {
			return ApplyResult{}, &protocol.ProtocolError{Code: protocol.ErrSchemaInvalid, Message: "invalid context record fields"}
		}
		if rec.Op == "put" || rec.Op == "patch" {
			if len(rec.Content) == 0 {
				return ApplyResult{}, &protocol.ProtocolError{Code: protocol.ErrSchemaInvalid, Message: "missing content for op=" + rec.Op}
			}
			canon, err := identity.CanonicalizeJSON(rec.Content)
			if err != nil {
				return ApplyResult{}, &protocol.ProtocolError{Code: protocol.ErrSchemaInvalid, Message: "invalid JSON content in context record"}
			}
			if got := identity.SHA256Prefixed(canon); got != rec.ContentHash {
				return ApplyResult{}, &protocol.ProtocolError{
					Code:    protocol.ErrSchemaInvalid,
					Message: fmt.Sprintf("content_hash mismatch for %s: got %s want %s", rec.RecordID, got, rec.ContentHash),
				}
			}
		} else if rec.Op != "delete" {
			return ApplyResult{}, &protocol.ProtocolError{Code: protocol.ErrSchemaInvalid, Message: "unsupported context op: " + rec.Op}
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	sp := s.getOrCreateSpace(spaceID)
	res := ApplyResult{}

	for _, rec := range records {
		rec.SpaceID = spaceID
		dedupKey := fmt.Sprintf("%s|%d|%s", rec.RecordID, rec.Version, rec.ContentHash)
		if sp.seen[dedupKey] {
			res.Skipped++
			continue
		}

		// Tombstone: purge mutable payload while preserving tombstone hash.
		if rec.Op == "delete" {
			rec.Content = nil
		}

		// Conflict detection against current latest version of key.
		if cur, exists := sp.latest[rec.Key]; exists {
			descends := false
			for _, ph := range rec.PrevHashes {
				if ph == cur.ContentHash {
					descends = true
					break
				}
			}
			if !descends && cur.ContentHash != rec.ContentHash {
				policy := rec.ConflictPolicy
				if policy == "" {
					policy = cur.ConflictPolicy
				}
				if policy != "automatic" {
					ce := protocol.ConflictEntry{
						ConflictID: fmt.Sprintf("conf_%s_%d", spaceID, len(s.conflicts)+1),
						Kind:       "context_divergence",
						ScopeID:    spaceID,
						Key:        rec.Key,
						Policy:     policy,
						Actors:     []string{cur.SourceAgent, rec.SourceAgent},
						Refs:       []string{cur.RecordID, rec.RecordID},
						Summary:    fmt.Sprintf("Concurrent update on key '%s' without descending prev_hash (%s vs %s)", rec.Key, cur.ContentHash, rec.ContentHash),
						DetectedAt: s.nowFn().UTC().Format(time.RFC3339),
					}
					s.conflicts = append(s.conflicts, ce)
					res.Conflicts = append(res.Conflicts, ce)
					// Preserve current record for non-automatic policies until explicitly resolved.
					seq := int64(len(sp.entries) + 1)
					sp.entries = append(sp.entries, logEntry{seq: seq, cursor: formatCursor(seq), record: rec})
					sp.seen[dedupKey] = true
					res.Applied++
					continue
				}
			}
		}

		seq := int64(len(sp.entries) + 1)
		sp.entries = append(sp.entries, logEntry{seq: seq, cursor: formatCursor(seq), record: rec})
		sp.seen[dedupKey] = true
		// Advance materialized view using HLC ordering when applying automatic/descendant writes.
		cur, exists := sp.latest[rec.Key]
		if !exists || protocol.CompareHLC(rec.HLC, cur.HLC) >= 0 {
			sp.latest[rec.Key] = rec
		}
		res.Applied++
	}

	res.Cursor = formatCursor(int64(len(sp.entries)))
	return res, nil
}

// Snapshot returns the full materialized view of a Shared Context Space plus its canonical snapshot_hash.
func (s *Store) Snapshot(spaceID string) protocol.ContextSyncPayload {
	s.mu.RLock()
	defer s.mu.RUnlock()
	sp, ok := s.spaces[spaceID]
	if !ok {
		return protocol.ContextSyncPayload{
			SpaceID:  spaceID,
			SyncMode: "snapshot",
			Cursor:   formatCursor(0),
			Records:  []protocol.ContextRecord{},
		}
	}
	keys := make([]string, 0, len(sp.latest))
	for k := range sp.latest {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	recs := make([]protocol.ContextRecord, 0, len(keys))
	for _, k := range keys {
		recs = append(recs, sp.latest[k])
	}
	canon, _ := identity.CanonicalizeWithoutSignature(recs)
	return protocol.ContextSyncPayload{
		SpaceID:      spaceID,
		SyncMode:     "snapshot",
		Cursor:       formatCursor(int64(len(sp.entries))),
		SnapshotHash: identity.SHA256Prefixed(canon),
		Records:      recs,
		HasMore:      false,
	}
}

// Delta returns all append-only records recorded strictly after sinceCursor.
func (s *Store) Delta(spaceID, sinceCursor string) protocol.ContextSyncPayload {
	s.mu.RLock()
	defer s.mu.RUnlock()
	sp, ok := s.spaces[spaceID]
	if !ok {
		sc := sinceCursor
		return protocol.ContextSyncPayload{
			SpaceID:     spaceID,
			SyncMode:    "delta",
			SinceCursor: &sc,
			Cursor:      formatCursor(0),
			Records:     []protocol.ContextRecord{},
		}
	}
	after := parseCursor(sinceCursor)
	recs := make([]protocol.ContextRecord, 0)
	for _, e := range sp.entries {
		if e.seq > after {
			recs = append(recs, e.record)
		}
	}
	sc := formatCursor(after)
	return protocol.ContextSyncPayload{
		SpaceID:     spaceID,
		SyncMode:    "delta",
		SinceCursor: &sc,
		Cursor:      formatCursor(int64(len(sp.entries))),
		Records:     recs,
		HasMore:     false,
	}
}

// Conflicts returns all recorded context conflicts (optionally filtered by spaceID).
func (s *Store) Conflicts(spaceID string) []protocol.ConflictEntry {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]protocol.ConflictEntry, 0)
	for _, c := range s.conflicts {
		if spaceID == "" || c.ScopeID == spaceID {
			out = append(out, c)
		}
	}
	return out
}

// ResolveConflict marks a context conflict resolved with actor and audit note.
func (s *Store) ResolveConflict(conflictID, resolvedBy, note string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.conflicts {
		if s.conflicts[i].ConflictID == conflictID {
			s.conflicts[i].Resolved = true
			s.conflicts[i].ResolvedBy = resolvedBy
			s.conflicts[i].ResolutionNote = note
			s.conflicts[i].ResolvedAt = s.nowFn().UTC().Format(time.RFC3339)
			return true
		}
	}
	return false
}
