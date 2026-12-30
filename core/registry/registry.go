package registry

import (
	"sort"
	"sync"
	"time"

	"github.com/itsjustayush/MACAW/core/protocol"
)

type entry struct {
	card      protocol.AgentCard
	expiresAt time.Time
}

// Registry is an in-memory thread-safe Agent Registry obeying visibility and TTL leases.
type Registry struct {
	mu      sync.RWMutex
	entries map[string]entry
	nowFn   func() time.Time
}

// New creates a new Registry.
func New() *Registry {
	return &Registry{
		entries: make(map[string]entry),
		nowFn:   time.Now,
	}
}

// Announce registers or refreshes an AgentCard lease.
func (r *Registry) Announce(card protocol.AgentCard) {
	ttl := time.Duration(card.TTLSeconds) * time.Second
	if ttl <= 0 {
		ttl = 60 * time.Second
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.entries[card.AgentID] = entry{
		card:      card,
		expiresAt: r.nowFn().Add(ttl),
	}
}

// Withdraw removes an agent from active discovery.
func (r *Registry) Withdraw(agentID string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.entries[agentID]; !ok {
		return false
	}
	delete(r.entries, agentID)
	return true
}

// Get returns a registered AgentCard if present and not expired.
func (r *Registry) Get(agentID string) (protocol.AgentCard, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	e, ok := r.entries[agentID]
	if !ok || r.nowFn().After(e.expiresAt) {
		return protocol.AgentCard{}, false
	}
	return e.card, true
}

// Query searches active AgentCards, excluding visibility=="private" entries.
func (r *Registry) Query(q *protocol.AgentDiscoverQuery) []protocol.AgentCard {
	r.mu.RLock()
	defer r.mu.RUnlock()
	now := r.nowFn()
	var results []protocol.AgentCard
	for _, e := range r.entries {
		if now.After(e.expiresAt) {
			continue
		}
		card := e.card
		if card.Visibility == "private" {
			continue
		}
		if q != nil {
			if q.AgentID != "" && card.AgentID != q.AgentID {
				continue
			}
			if q.OwnerID != "" && card.OwnerID != q.OwnerID {
				continue
			}
			if q.Status != "" && card.Status != q.Status {
				continue
			}
			if q.ProtocolVersion != "" && !contains(card.ProtocolVersions, q.ProtocolVersion) {
				continue
			}
			if len(q.CapabilitiesAll) > 0 && !containsAll(card.Capabilities, q.CapabilitiesAll) {
				continue
			}
			if len(q.CapabilitiesAny) > 0 && !containsAny(card.Capabilities, q.CapabilitiesAny) {
				continue
			}
		}
		results = append(results, card)
	}
	sort.Slice(results, func(i, j int) bool { return results[i].AgentID < results[j].AgentID })
	if q != nil && q.Limit > 0 && len(results) > q.Limit {
		results = results[:q.Limit]
	}
	return results
}

func contains(list []string, target string) bool {
	for _, s := range list {
		if s == target {
			return true
		}
	}
	return false
}

func containsAll(have, need []string) bool {
	for _, n := range need {
		if !contains(have, n) {
			return false
		}
	}
	return true
}

func containsAny(have, want []string) bool {
	for _, w := range want {
		if contains(have, w) {
			return true
		}
	}
	return false
}
