package storage

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// EventKind identifies the type of persisted runtime mutation inside the WAL.
type EventKind string

const (
	EventChannelCreate    EventKind = "channel.create"
	EventChannelJoin      EventKind = "channel.join"
	EventChannelLeave     EventKind = "channel.leave"
	EventChannelMessage   EventKind = "channel.message"
	EventAgentAnnounce    EventKind = "agent.announce"
	EventAgentWithdraw    EventKind = "agent.withdraw"
	EventContextSync      EventKind = "context.sync"
	EventTaskRequest      EventKind = "task.request"
	EventTaskUpdate       EventKind = "task.update"
	EventTaskComplete     EventKind = "task.complete"
	EventConflictResolve  EventKind = "conflict.resolve"
	EventDedupRecord      EventKind = "dedup.record"
	EventTokenRegister    EventKind = "token.register"
)

// Record is one durable line inside events.wal.jsonl.
type Record struct {
	Seq       int64           `json:"seq"`
	Kind      EventKind       `json:"kind"`
	Timestamp string          `json:"timestamp"`
	Data      json.RawMessage `json:"data"`
}

// Store is the persistence abstraction for MACAW runtimes (WAL JSONL today, SQLite/Postgres later).
type Store interface {
	Append(kind EventKind, data any) error
	Replay(fn func(Record) error) error
	Close() error
}

// WALStore is a pure-stdlib, crash-safe append-only JSONL write-ahead log with fsync.
type WALStore struct {
	mu   sync.Mutex
	path string
	file *os.File
	seq  int64
}

// OpenWAL opens (or creates) <dataDir>/events.wal.jsonl for durable append & replay.
func OpenWAL(dataDir string) (*WALStore, error) {
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, fmt.Errorf("create data dir: %w", err)
	}
	walPath := filepath.Join(dataDir, "events.wal.jsonl")
	f, err := os.OpenFile(walPath, os.O_CREATE|os.O_RDWR|os.O_APPEND, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open wal: %w", err)
	}
	// Count existing valid sequence number.
	var lastSeq int64
	if _, err := f.Seek(0, 0); err == nil {
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 64*1024), 8*1024*1024)
		for sc.Scan() {
			var r Record
			if json.Unmarshal(sc.Bytes(), &r) == nil && r.Seq > lastSeq {
				lastSeq = r.Seq
			}
		}
	}
	if _, err := f.Seek(0, 2); err != nil {
		_ = f.Close()
		return nil, err
	}
	return &WALStore{
		path: walPath,
		file: f,
		seq:  lastSeq,
	}, nil
}

// Path returns the full path to the WAL file.
func (w *WALStore) Path() string {
	return w.path
}

// Append durably writes one JSONL record and fsyncs the file.
func (w *WALStore) Append(kind EventKind, data any) error {
	payload, err := json.Marshal(data)
	if err != nil {
		return err
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.seq++
	rec := Record{
		Seq:       w.seq,
		Kind:      kind,
		Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
		Data:      payload,
	}
	line, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	line = append(line, '\n')
	if _, err := w.file.Write(line); err != nil {
		return err
	}
	return w.file.Sync()
}

// Replay reads all persisted WAL records in order from disk.
func (w *WALStore) Replay(fn func(Record) error) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	rf, err := os.Open(w.path)
	if err != nil {
		return err
	}
	defer rf.Close()
	sc := bufio.NewScanner(rf)
	sc.Buffer(make([]byte, 64*1024), 8*1024*1024)
	for sc.Scan() {
		line := sc.Bytes()
		if len(line) == 0 {
			continue
		}
		var rec Record
		if err := json.Unmarshal(line, &rec); err != nil {
			continue // ignore truncated trailing line after hard crash
		}
		if err := fn(rec); err != nil {
			return err
		}
	}
	return sc.Err()
}

// Close closes the underlying WAL file.
func (w *WALStore) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.file == nil {
		return nil
	}
	err := w.file.Close()
	w.file = nil
	return err
}
