// Package dashboard serves the streaming UI (SSE + static) for the squad.
package dashboard

import (
	"encoding/json"
	"fmt"
	"net/http"
	"redsquad/internal/engine"
	"redsquad/internal/store"
	"redsquad/internal/types"
	"time"
)

// Server is the HTTP + SSE front-end over the engine state.
type Server struct {
	state *engine.State
	store *store.Store
	ctrl  *engine.Control
	index []byte
}

func NewServer(state *engine.State, index []byte) *Server {
	return &Server{state: state, index: index}
}

// UseStore connects the historical DB so the dashboard can render chart data.
func (s *Server) UseStore(st *store.Store) { s.store = st }

// UseControl connects the approval gate + kill switch to the API.
func (s *Server) UseControl(c *engine.Control) { s.ctrl = c }

// Handler wires the routes.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(s.index)
	})
	mux.HandleFunc("/api/state", s.handleState)
	mux.HandleFunc("/api/history", s.handleHistory)
	mux.HandleFunc("/api/findings", s.handleFindings)
	mux.HandleFunc("/api/pending", s.handlePending)
	mux.HandleFunc("/api/approve", s.handleApprove)
	mux.HandleFunc("/api/deny", s.handleDeny)
	mux.HandleFunc("/api/stop", s.handleStop)
	mux.HandleFunc("/api/kill", s.handleKill)
	mux.HandleFunc("/api/audit", s.handleAudit)
	mux.HandleFunc("/events", s.handleEvents)
	return mux
}

// handleFindings returns the full stored finding set (SQLite history).
func (s *Server) handleFindings(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if s.store == nil {
		_, _ = w.Write([]byte(`[]`))
		return
	}
	fs, _ := s.store.Findings()
	_ = json.NewEncoder(w).Encode(fs)
}

// handlePending lists approval-gate keys waiting for an operator.
func (s *Server) handlePending(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if s.ctrl == nil {
		_, _ = w.Write([]byte(`[]`))
		return
	}
	_ = json.NewEncoder(w).Encode(s.ctrl.Pending())
}

// handleApprove approves a gated key: /api/approve?key=T@L&actor=x
func (s *Server) handleApprove(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	key := r.URL.Query().Get("key")
	actor := r.URL.Query().Get("actor")
	if key == "" || s.ctrl == nil {
		http.Error(w, "need ?key=", http.StatusBadRequest)
		return
	}
	if actor == "" {
		actor = "dashboard"
	}
	s.ctrl.Approve(key, actor)
	_, _ = w.Write([]byte(`{"approved":"` + key + `"}`))
}

// handleDeny denies a gated key permanently: /api/deny?key=T@L&actor=x
func (s *Server) handleDeny(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	key := r.URL.Query().Get("key")
	actor := r.URL.Query().Get("actor")
	if key == "" || s.ctrl == nil {
		http.Error(w, "need ?key=", http.StatusBadRequest)
		return
	}
	if actor == "" {
		actor = "dashboard"
	}
	s.ctrl.Deny(key, actor)
	_, _ = w.Write([]byte(`{"denied":"` + key + `"}`))
}

// handleStop ends the active engagement (POST /api/stop?reason=…). It cancels
// the run context only — the dashboard/HTTP server and SQLite charts stay up.
// Wrapped by the Basic-auth middleware when --auth is active, like every route.
func (s *Server) handleStop(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if s.ctrl == nil {
		http.Error(w, "no control", http.StatusInternalServerError)
		return
	}
	reason := r.URL.Query().Get("reason")
	if reason == "" {
		reason = "operator (dashboard)"
	}
	s.ctrl.Stop(reason)
	_, _ = w.Write([]byte(`{"stop":"acknowledged"}`))
}

// handleKill pulls the kill switch: /api/kill?reason=…
func (s *Server) handleKill(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if s.ctrl == nil {
		http.Error(w, "no control", http.StatusInternalServerError)
		return
	}
	reason := r.URL.Query().Get("reason")
	if reason == "" {
		reason = "operator (dashboard)"
	}
	s.ctrl.Kill(reason)
	_, _ = w.Write([]byte(`{"kill":"acknowledged"}`))
}

// handleAudit returns the full immutable audit trail.
func (s *Server) handleAudit(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if s.store == nil {
		_, _ = w.Write([]byte(`[]`))
		return
	}
	a, _ := s.store.Audit()
	_ = json.NewEncoder(w).Encode(a)
}

// handleHistory returns aggregated chart data for the interactive dashboard.
func (s *Server) handleHistory(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if s.store == nil {
		_, _ = w.Write([]byte(`{"bySeverity":[],"byTarget":[],"timeline":[]}`))
		return
	}
	bySev, _ := s.store.FindingsBySeverity()
	byTgt, _ := s.store.FindingsByTarget()
	byTech, _ := s.store.FindingsByTech()
	tl, _ := s.store.Timeline()
	_ = json.NewEncoder(w).Encode(struct {
		BySeverity []store.SevCount    `json:"bySeverity"`
		ByTarget   []store.TargetCount `json:"byTarget"`
		ByTech     []store.TechCount   `json:"byTech"`
		Timeline   []store.TimePoint   `json:"timeline"`
	}{BySeverity: bySev, ByTarget: byTgt, ByTech: byTech, Timeline: tl})
}

func (s *Server) handleState(w http.ResponseWriter, _ *http.Request) {
	findings, agents, _ := s.state.Snapshot()
	payload := struct {
		Agents   map[string]string `json:"agents"`
		Findings []*types.Finding  `json:"findings"`
	}{Agents: agents, Findings: findings}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(payload)
}

// handleEvents streams engine events as Server-Sent Events.
func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request) {
	fl, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	fl.Flush()

	// heartbeat so idle connections stay open
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case e := <-s.state.Events():
			b, _ := json.Marshal(e)
			_, _ = fmt.Fprintf(w, "data: %s\n\n", b)
			fl.Flush()
		case <-ticker.C:
			_, _ = fmt.Fprintf(w, ": hb\n\n")
			fl.Flush()
		}
	}
}
