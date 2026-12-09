package engine

import (
	"encoding/json"
	"os"
	"sync"
	"time"

	"redsquad/internal/store"
	"redsquad/internal/types"
)

// State is the shared, thread-safe sink for events and findings, and the
// snapshot source for the dashboard. When a Store is attached via UseStore,
// every finding/event is also persisted to SQLite.
type State struct {
	mu       sync.Mutex
	findings []*types.Finding
	events   chan types.Event
	agents   map[string]string // agentID -> status
	store    *store.Store      // optional persistence layer
}

func NewState() *State {
	return &State{
		events: make(chan types.Event, 512),
		agents: map[string]string{},
	}
}

// UseStore attaches a SQLite store; persistence is a best-effort side effect.
func (s *State) UseStore(st *store.Store) { s.store = st }

func (s *State) AddFinding(f *types.Finding) {
	s.mu.Lock()
	s.findings = append(s.findings, f)
	s.mu.Unlock()
	if s.store != nil {
		_ = s.store.AddFinding(f)
	}
}

func (s *State) SetAgent(id, status string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.agents[id] = status
}

// Push sends an event to the streaming channel. Non-blocking: if no dashboard
// client is draining, live feed logs drop rather than stalling the agents.
// Findings are persisted separately in state and are never lost.
func (s *State) Push(e types.Event) {
	select {
	case s.events <- e:
	default:
	}
	if s.store != nil && e.Kind != "" {
		if e.At.IsZero() {
			e.At = time.Now().UTC()
		}
		_ = s.store.AddEvent(e)
	}
}

// Events returns the read channel for streaming (dashboard).
func (s *State) Events() <-chan types.Event { return s.events }

// Save persists findings + agents to a JSON file (e.g. data/engagement.json).
func (s *State) Save(path string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	payload := struct {
		Findings []*types.Finding  `json:"findings"`
		Agents   map[string]string `json:"agents"`
	}{Findings: s.findings, Agents: s.agents}
	b, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o644)
}

// Snapshot is a point-in-time copy for REST/polling.
func (s *State) Snapshot() ([]*types.Finding, map[string]string, int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	fs := make([]*types.Finding, len(s.findings))
	copy(fs, s.findings)
	ag := map[string]string{}
	for k, v := range s.agents {
		ag[k] = v
	}
	return fs, ag, len(fs)
}
