package channels

import (
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/itsjustayush/MACAW/core/protocol"
)

// ChannelMessage wraps a routed envelope with a monotonic channel sequence number.
type ChannelMessage struct {
	Seq      int64             `json:"seq"`
	Channel  string            `json:"channel"`
	Envelope protocol.Envelope `json:"envelope"`
}

// ChannelInfo describes an active A2A channel.
type ChannelInfo struct {
	ID           string   `json:"id"`
	Topic        string   `json:"topic,omitempty"`
	ProjectID    string   `json:"project_id,omitempty"`
	CreatedBy    string   `json:"created_by,omitempty"`
	CreatedAt    string   `json:"created_at"`
	Members      []string `json:"members"`
	MessageCount int      `json:"message_count"`
}

type channelState struct {
	id        string
	topic     string
	projectID string
	createdBy string
	createdAt string
	members   map[string]bool
	messages  []ChannelMessage
}

// NormalizeID strips an optional "team:" prefix and normalizes whitespace.
func NormalizeID(raw string) string {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(s, "team:")
	return strings.TrimSpace(s)
}

// Broker manages named A2A channels (team:<id>) with ordered transcripts and membership tracking.
type Broker struct {
	mu       sync.RWMutex
	channels map[string]*channelState
	nowFn    func() time.Time
}

// New creates a new in-memory channel Broker.
func New() *Broker {
	return &Broker{
		channels: make(map[string]*channelState),
		nowFn:    time.Now,
	}
}

func (b *Broker) getOrCreateLocked(id string) *channelState {
	ch, ok := b.channels[id]
	if !ok {
		ch = &channelState{
			id:        id,
			members:   make(map[string]bool),
			createdAt: b.nowFn().UTC().Format(time.RFC3339),
		}
		b.channels[id] = ch
	}
	return ch
}

// Create creates (or returns an existing) named A2A channel.
func (b *Broker) Create(id, topic, projectID, createdBy string) (ChannelInfo, *protocol.ProtocolError) {
	nid := NormalizeID(id)
	if nid == "" {
		return ChannelInfo{}, &protocol.ProtocolError{Code: protocol.ErrSchemaInvalid, Message: "channel id is required"}
	}
	if strings.ContainsAny(nid, " \t\r\n/") {
		return ChannelInfo{}, &protocol.ProtocolError{Code: protocol.ErrSchemaInvalid, Message: "channel id must not contain spaces or '/'"}
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	ch := b.getOrCreateLocked(nid)
	if topic != "" {
		ch.topic = topic
	}
	if projectID != "" {
		ch.projectID = projectID
	}
	if createdBy != "" && ch.createdBy == "" {
		ch.createdBy = createdBy
	}
	return snapshotLocked(ch), nil
}

// Join adds an agent to a channel (auto-creating the channel if absent).
func (b *Broker) Join(id, agentID string) (ChannelInfo, error) {
	nid := NormalizeID(id)
	if nid == "" || agentID == "" {
		return ChannelInfo{}, fmt.Errorf("channel id and agent_id are required")
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	ch := b.getOrCreateLocked(nid)
	ch.members[agentID] = true
	return snapshotLocked(ch), nil
}

// Leave removes an agent from a channel.
func (b *Broker) Leave(id, agentID string) {
	nid := NormalizeID(id)
	b.mu.Lock()
	defer b.mu.Unlock()
	if ch, ok := b.channels[nid]; ok {
		delete(ch.members, agentID)
	}
}

// Append records an envelope on a channel and returns the sequence entry plus member list copy.
func (b *Broker) Append(id string, env protocol.Envelope) (ChannelMessage, []string) {
	nid := NormalizeID(id)
	b.mu.Lock()
	defer b.mu.Unlock()
	ch := b.getOrCreateLocked(nid)
	if env.Sender != "" {
		ch.members[env.Sender] = true
	}
	cm := ChannelMessage{
		Seq:      int64(len(ch.messages) + 1),
		Channel:  nid,
		Envelope: env,
	}
	ch.messages = append(ch.messages, cm)
	members := make([]string, 0, len(ch.members))
	for m := range ch.members {
		members = append(members, m)
	}
	sort.Strings(members)
	return cm, members
}

// Messages returns channel messages with seq > since (optionally bounded by limit).
func (b *Broker) Messages(id string, since int64, limit int) ([]ChannelMessage, bool) {
	nid := NormalizeID(id)
	b.mu.RLock()
	defer b.mu.RUnlock()
	ch, ok := b.channels[nid]
	if !ok {
		return []ChannelMessage{}, false
	}
	out := make([]ChannelMessage, 0)
	for _, m := range ch.messages {
		if m.Seq > since {
			out = append(out, m)
			if limit > 0 && len(out) >= limit {
				break
			}
		}
	}
	return out, true
}

// Info returns metadata for a single channel.
func (b *Broker) Info(id string) (ChannelInfo, bool) {
	nid := NormalizeID(id)
	b.mu.RLock()
	defer b.mu.RUnlock()
	ch, ok := b.channels[nid]
	if !ok {
		return ChannelInfo{}, false
	}
	return snapshotLocked(ch), true
}

// List returns metadata for all channels sorted by ID.
func (b *Broker) List() []ChannelInfo {
	b.mu.RLock()
	defer b.mu.RUnlock()
	out := make([]ChannelInfo, 0, len(b.channels))
	for _, ch := range b.channels {
		out = append(out, snapshotLocked(ch))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func snapshotLocked(ch *channelState) ChannelInfo {
	members := make([]string, 0, len(ch.members))
	for m := range ch.members {
		members = append(members, m)
	}
	sort.Strings(members)
	return ChannelInfo{
		ID:           ch.id,
		Topic:        ch.topic,
		ProjectID:    ch.projectID,
		CreatedBy:    ch.createdBy,
		CreatedAt:    ch.createdAt,
		Members:      members,
		MessageCount: len(ch.messages),
	}
}
