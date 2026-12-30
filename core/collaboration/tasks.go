package collaboration

import (
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/itsjustayush/MACAW/core/protocol"
)

// TaskRecord tracks a contract's current derived state and ownership metadata.
type TaskRecord struct {
	Contract  protocol.TaskContract `json:"contract"`
	State     string                `json:"state"`
	UpdatedAt string                `json:"updated_at"`
}

// Tracker manages Task Contracts, lifecycle state transitions, and active allowed_paths overlap detection.
type Tracker struct {
	mu        sync.RWMutex
	tasks     map[string]TaskRecord
	conflicts []protocol.ConflictEntry
	nowFn     func() time.Time
}

// New creates a new collaboration Tracker.
func New() *Tracker {
	return &Tracker{
		tasks: make(map[string]TaskRecord),
		nowFn: time.Now,
	}
}

func isActive(state string) bool {
	return state == "ACCEPTED" || state == "IN_PROGRESS"
}

// Propose registers a new TaskContract in PROPOSED state and rejects overlapping
// allowed_paths against already active tasks owned by another agent.
func (tr *Tracker) Propose(contract protocol.TaskContract) *protocol.ProtocolError {
	if contract.ContractID == "" || contract.ProjectID == "" || contract.AssignedAgent == "" {
		return &protocol.ProtocolError{Code: protocol.ErrSchemaInvalid, Message: "contract missing required fields"}
	}
	tr.mu.Lock()
	defer tr.mu.Unlock()
	if _, exists := tr.tasks[contract.ContractID]; exists {
		return &protocol.ProtocolError{Code: protocol.ErrConflictDetected, Message: "contract_id already exists: " + contract.ContractID}
	}
	if ce := tr.findOverlapLocked(contract); ce != nil {
		tr.conflicts = append(tr.conflicts, *ce)
		return &protocol.ProtocolError{Code: protocol.ErrConflictDetected, Message: ce.Summary}
	}
	tr.tasks[contract.ContractID] = TaskRecord{
		Contract:  contract,
		State:     "PROPOSED",
		UpdatedAt: tr.nowFn().UTC().Format(time.RFC3339),
	}
	return nil
}

// Transition validates and applies a task state transition (checking path overlaps when entering active states).
func (tr *Tracker) Transition(contractID, fromState, toState string) *protocol.ProtocolError {
	if !protocol.IsValidTaskTransition(fromState, toState) {
		return &protocol.ProtocolError{Code: protocol.ErrInvalidTransition, Message: "illegal transition " + fromState + " -> " + toState}
	}
	tr.mu.Lock()
	defer tr.mu.Unlock()
	rec, ok := tr.tasks[contractID]
	if !ok {
		// Allow stateless transition validation when contract was not pre-registered via task.request.
		return nil
	}
	if rec.State != fromState {
		return &protocol.ProtocolError{
			Code:    protocol.ErrInvalidTransition,
			Message: fmt.Sprintf("state mismatch for %s: current=%s from=%s", contractID, rec.State, fromState),
		}
	}
	if isActive(toState) {
		if ce := tr.findOverlapLocked(rec.Contract); ce != nil {
			tr.conflicts = append(tr.conflicts, *ce)
			return &protocol.ProtocolError{Code: protocol.ErrConflictDetected, Message: ce.Summary}
		}
	}
	rec.State = toState
	rec.UpdatedAt = tr.nowFn().UTC().Format(time.RFC3339)
	tr.tasks[contractID] = rec
	return nil
}

// Complete marks a tracked task COMPLETED (or INTEGRATED).
func (tr *Tracker) Complete(contractID, status string) *protocol.ProtocolError {
	if status != "COMPLETED" && status != "INTEGRATED" {
		return &protocol.ProtocolError{Code: protocol.ErrInvalidTransition, Message: "invalid completion status: " + status}
	}
	tr.mu.Lock()
	defer tr.mu.Unlock()
	rec, ok := tr.tasks[contractID]
	if !ok {
		return nil
	}
	rec.State = status
	rec.UpdatedAt = tr.nowFn().UTC().Format(time.RFC3339)
	tr.tasks[contractID] = rec
	return nil
}

// List returns tracked tasks (optionally filtered by projectID).
func (tr *Tracker) List(projectID string) []TaskRecord {
	tr.mu.RLock()
	defer tr.mu.RUnlock()
	out := make([]TaskRecord, 0, len(tr.tasks))
	for _, r := range tr.tasks {
		if projectID == "" || r.Contract.ProjectID == projectID {
			out = append(out, r)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Contract.ContractID < out[j].Contract.ContractID })
	return out
}

// Conflicts returns recorded path-overlap conflicts.
func (tr *Tracker) Conflicts(projectID string) []protocol.ConflictEntry {
	tr.mu.RLock()
	defer tr.mu.RUnlock()
	out := make([]protocol.ConflictEntry, 0)
	for _, c := range tr.conflicts {
		if projectID == "" || c.ScopeID == projectID {
			out = append(out, c)
		}
	}
	return out
}

// ResolveConflict marks a path-overlap conflict resolved with actor and audit note.
func (tr *Tracker) ResolveConflict(conflictID, resolvedBy, note string) bool {
	tr.mu.Lock()
	defer tr.mu.Unlock()
	for i := range tr.conflicts {
		if tr.conflicts[i].ConflictID == conflictID {
			tr.conflicts[i].Resolved = true
			tr.conflicts[i].ResolvedBy = resolvedBy
			tr.conflicts[i].ResolutionNote = note
			tr.conflicts[i].ResolvedAt = tr.nowFn().UTC().Format(time.RFC3339)
			return true
		}
	}
	return false
}

func (tr *Tracker) findOverlapLocked(candidate protocol.TaskContract) *protocol.ConflictEntry {
	if len(candidate.AllowedPaths) == 0 {
		return nil
	}
	for _, existing := range tr.tasks {
		if existing.Contract.ContractID == candidate.ContractID {
			continue
		}
		if existing.Contract.ProjectID != candidate.ProjectID {
			continue
		}
		if !isActive(existing.State) {
			continue
		}
		if existing.Contract.AssignedAgent == candidate.AssignedAgent {
			continue
		}
		for _, p1 := range existing.Contract.AllowedPaths {
			for _, p2 := range candidate.AllowedPaths {
				if PatternsOverlap(p1, p2) {
					return &protocol.ConflictEntry{
						ConflictID: fmt.Sprintf("conf_path_%s_%d", candidate.ProjectID, len(tr.conflicts)+1),
						Kind:       "path_overlap",
						ScopeID:    candidate.ProjectID,
						Key:        p2,
						Policy:     "human_mediated",
						Actors:     []string{existing.Contract.AssignedAgent, candidate.AssignedAgent},
						Refs:       []string{existing.Contract.ContractID, candidate.ContractID},
						Summary: fmt.Sprintf(
							"allowed_paths overlap: '%s' (%s, '%s') conflicts with active task '%s' (%s, '%s')",
							candidate.ContractID, candidate.AssignedAgent, p2,
							existing.Contract.ContractID, existing.Contract.AssignedAgent, p1,
						),
						DetectedAt: tr.nowFn().UTC().Format(time.RFC3339),
					}
				}
			}
		}
	}
	return nil
}

func normalizePath(p string) string {
	p = strings.ReplaceAll(strings.TrimSpace(p), "\\", "/")
	for strings.HasPrefix(p, "./") {
		p = strings.TrimPrefix(p, "./")
	}
	return strings.Trim(p, "/")
}

func staticPrefix(pat string) string {
	for i, ch := range pat {
		if ch == '*' || ch == '?' || ch == '[' {
			return pat[:i]
		}
	}
	return pat
}

func globToRegexp(pat string) *regexp.Regexp {
	np := normalizePath(pat)
	if strings.HasSuffix(np, "/**") {
		return regexp.MustCompile("^" + regexp.QuoteMeta(strings.TrimSuffix(np, "/**")) + "(/.*)?$")
	}
	var b strings.Builder
	b.WriteByte('^')
	for i := 0; i < len(np); i++ {
		if i+1 < len(np) && np[i] == '*' && np[i+1] == '*' {
			b.WriteString(".*")
			i++
		} else if np[i] == '*' {
			b.WriteString("[^/]*")
		} else if np[i] == '?' {
			b.WriteString("[^/]")
		} else {
			b.WriteString(regexp.QuoteMeta(string(np[i])))
		}
	}
	b.WriteByte('$')
	return regexp.MustCompile(b.String())
}

// PatternsOverlap conservatively detects whether two glob patterns may match the same file path.
func PatternsOverlap(a, b string) bool {
	na, nb := normalizePath(a), normalizePath(b)
	if na == nb {
		return true
	}
	if globToRegexp(na).MatchString(nb) || globToRegexp(nb).MatchString(na) {
		return true
	}
	if ok, _ := path.Match(na, nb); ok {
		return true
	}
	if ok, _ := path.Match(nb, na); ok {
		return true
	}
	pa, pb := staticPrefix(na), staticPrefix(nb)
	if pa == "" || pb == "" {
		return strings.Contains(na, "**") || strings.Contains(nb, "**") || (!strings.Contains(na, "/") && !strings.Contains(nb, "/"))
	}
	if strings.HasPrefix(pa, pb) || strings.HasPrefix(pb, pa) {
		shorter, shorterPat := pa, na
		longer := pb
		if len(pb) < len(pa) {
			shorter, shorterPat = pb, nb
			longer = pa
		}
		if strings.Contains(shorterPat, "**") {
			return true
		}
		tail := strings.Trim(strings.TrimPrefix(longer, shorter), "/")
		if !strings.Contains(tail, "/") && (strings.Contains(na, "*") || strings.Contains(nb, "*")) {
			return true
		}
	}
	return false
}
