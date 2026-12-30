package messaging

import (
	"sync"
	"time"

	"github.com/itsjustayush/MACAW/core/protocol"
)

type dedupKey struct {
	sender string
	key    string
}

type dedupEntry struct {
	payloadHash string
	messageID   string
	seenAt      time.Time
}

// Deduplicator enforces at-least-once idempotent delivery and detects
// idempotency_key reuse with a mutated payload (REPLAY_DETECTED).
type Deduplicator struct {
	mu      sync.Mutex
	window  time.Duration
	entries map[dedupKey]dedupEntry
	nowFn   func() time.Time
}

// NewDeduplicator creates a Deduplicator with the given retention window (default 24h).
func NewDeduplicator(window time.Duration) *Deduplicator {
	if window <= 0 {
		window = protocol.DefaultDedupWindow
	}
	return &Deduplicator{
		window:  window,
		entries: make(map[dedupKey]dedupEntry),
		nowFn:   time.Now,
	}
}

// CheckResult indicates whether a message is fresh, an idempotent retry, or a replay attack.
type CheckResult int

const (
	ResultFresh CheckResult = iota
	ResultDuplicate
	ResultReplayTampered
)

// CheckAndRecord checks (sender, idempotency_key, payloadHash) atomically.
func (d *Deduplicator) CheckAndRecord(sender, idempotencyKey, payloadHash, messageID string) (CheckResult, string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	now := d.nowFn()

	// Lazy prune expired entries when map grows.
	if len(d.entries) > 4096 {
		for k, e := range d.entries {
			if now.Sub(e.seenAt) > d.window {
				delete(d.entries, k)
			}
		}
	}

	dk := dedupKey{sender: sender, key: idempotencyKey}
	if prev, ok := d.entries[dk]; ok && now.Sub(prev.seenAt) <= d.window {
		if prev.payloadHash == payloadHash {
			return ResultDuplicate, prev.messageID
		}
		return ResultReplayTampered, prev.messageID
	}
	d.entries[dk] = dedupEntry{
		payloadHash: payloadHash,
		messageID:   messageID,
		seenAt:      now,
	}
	return ResultFresh, messageID
}
