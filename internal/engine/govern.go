package engine

// Governance layer: a strict RoE action gate (any tool/target must pass before
// executing) plus the concurrency control — a human-in-the-loop Approval Gate
// and a global Kill Switch. Designed to be race-free: shared mutable state is
// guarded by a mutex, the approval path blocks on a channel, and the kill
// switch propagates through a context cancellation that every agent observes.

import (
	"context"
	"strconv"
	"sync"
	"time"

	"redsquad/internal/store"
	"redsquad/internal/types"
)

// ---------------------------------------------------------------------------
// RoE middleware — validates a destination before any tool acts on it.
// Returns the decision and a short reason for the audit trail.
// ---------------------------------------------------------------------------
func CheckAction(addr string, auth types.Authorization) (allow bool, reason string) {
	if !auth.Valid() {
		return false, "authorization window invalid (owner/scope/expiry)"
	}
	if !InScope(addr, auth.Scope) {
		return false, "destination OUTSIDE declared scope: refused"
	}
	return true, "authorized: in scope, window valid"
}

// ---------------------------------------------------------------------------
// Control — approval gate + kill switch, one instance owned by the Orchestrator.
// ---------------------------------------------------------------------------
type Control struct {
	mu         sync.Mutex
	ctx        context.Context // kill-switch root
	cancel     context.CancelFunc
	state      *State
	stopCtx    context.Context // active engagement (cancelled by Stop, not Kill)
	stopCancel context.CancelFunc
	approve    chan ApprovalRequest // pending approvals (buffered)
	pending    map[string]bool      // gateKey currently awaiting approval
	approved   map[string]bool      // gateKeys already approved this run
	denied     map[string]bool      // gateKeys denied (skip)
	enabled    bool                 // approval gate active (else auto-allow)
	gateLevel  int                  // intrusive level threshold (L>=gateLevel needs approval)
}

// ApprovalRequest is emitted over SSE when an agent waits at a gate.
type ApprovalRequest struct {
	Key     string    `json:"key"`
	Target  string    `json:"target"`
	Level   int       `json:"level"`
	AgentID string    `json:"agent_id"`
	At      time.Time `json:"at"`
}

// NewControl builds a Control on top of a State (for SSE events + audit).
func NewControl(state *State) *Control {
	ctx, cancel := context.WithCancel(context.Background())
	return &Control{
		ctx: ctx, cancel: cancel, state: state,
		approve:   make(chan ApprovalRequest, 64),
		pending:   map[string]bool{},
		approved:  map[string]bool{},
		denied:    map[string]bool{},
		enabled:   false, // ApprovalGate off by default; enable via SetApprovals
		gateLevel: 5,     // L5+ (exploit-advanced/lateral) is the intrusive boundary
	}
}

// Context returns the kill-switch-aware root context for all agents.
func (c *Control) Context() context.Context { return c.ctx }

// SetApprovals turns the human-in-the-loop gate on/off and sets the threshold.
func (c *Control) SetApprovals(enabled bool, gateLevel int) {
	if gateLevel < 2 {
		gateLevel = 2
	}
	c.mu.Lock()
	c.enabled = enabled
	c.gateLevel = gateLevel
	c.mu.Unlock()
}

// IsKilled reports whether the kill switch was pulled.
func (c *Control) IsKilled() bool { return c.ctx.Err() != nil }

// EngagementContext returns a context for the active engagement, derived from
// the kill-switch root. It is cancelled by Stop() (end this run) or by Kill()
// (abort everything) and by the caller's deferred cancel. Reusing it for a new
// run cancels any previous live engagement so only one is active at a time.
func (c *Control) EngagementContext(timeout time.Duration) (context.Context, context.CancelFunc) {
	c.mu.Lock()
	if c.stopCancel != nil {
		c.stopCancel()
	}
	var ctx context.Context
	var cancel context.CancelFunc
	// derive from the kill-switch root: Stop() and Kill() both reach it (the
	// timeout child auto-fires; its cancel is returned + stored, not leaked).
	if timeout > 0 {
		ctx, cancel = context.WithTimeout(c.ctx, timeout)
	} else {
		ctx, cancel = context.WithCancel(c.ctx)
	}
	c.stopCtx = ctx
	c.stopCancel = cancel
	c.mu.Unlock()
	return ctx, cancel
}

// Stop ends the active engagement: it cancels the run context (agents see
// ctx.Err and wind down) without touching the kill-switch root, the HTTP
// server, or the SQLite-backed charts. Safe to call with no live run.
func (c *Control) Stop(reason string) {
	c.mu.Lock()
	has := c.stopCancel != nil
	cancel := c.stopCancel
	c.mu.Unlock()
	if !has {
		return
	}
	cancel()
	c.audit("orchestrator", "stop", "", "stop", reason)
	c.state.Push(types.Event{Kind: "stop", AgentID: "orchestrator", Target: "ALL",
		Message: "STOP ENGAGEMENT: " + reason})
}

// Kill aborts every agent and subprocess by cancelling the root context.
func (c *Control) Kill(reason string) {
	c.mu.Lock()
	c.cancel()
	c.mu.Unlock()
	c.audit("orchestrator", "kill", "", "kill", reason)
	c.state.Push(types.Event{Kind: "kill", AgentID: "orchestrator", Target: "ALL",
		Message: "KILL SWITCH: aborting all agents (" + reason + ")"})
}

// Gate is reached by an agent before entering an intrusive level. It returns
// true when the agent may proceed. It blocks on approval when the gate is
// enabled, returns false immediately if denied/killed.
func (c *Control) Gate(ctx context.Context, target string, level int, agentID string) bool {
	if c.IsKilled() {
		return false
	}
	key := target + "@" + strconv.Itoa(level)
	newGate := false
	c.mu.Lock()
	if !c.enabled || level < c.gateLevel {
		c.mu.Unlock()
		c.audit(agentID, "gate"+strconv.Itoa(level), target, "allow", "below/disabled gate")
		return true
	}
	if c.approved[key] {
		c.mu.Unlock()
		c.audit(agentID, "gate"+strconv.Itoa(level), target, "allow", "pre-approved")
		return true
	}
	if c.denied[key] {
		c.mu.Unlock()
		c.audit(agentID, "gate"+strconv.Itoa(level), target, "deny", "pre-denied")
		return false
	}
	if !c.pending[key] {
		c.pending[key] = true
		newGate = true
	}
	c.mu.Unlock()

	// Side effects happen outside the mutex so DB/audit writes and the SSE push
	// never hold the gate lock (contention would deadlock under load).
	if newGate {
		c.audit(agentID, "gate"+strconv.Itoa(level), target, "pending", "awaiting approval")
		req := ApprovalRequest{Key: key, Target: target, Level: level, AgentID: agentID, At: time.Now()}
		select {
		case c.approve <- req:
		default: // vestigial — Pending() polls the map; never let this block the mutex
		}
		c.state.Push(types.Event{Kind: "approval", AgentID: agentID, Target: target,
			Level: level, Message: "approval required at level " + strconv.Itoa(level)})
	}

	// Wait for Approve/Deny/Kill. Poll approved-map + ctx to keep it simple and
	// race-free (a per-key chan would need bookkeeping; the map + short poll is
	// fine because agents wait at most a few hundred ms between checks).
	for {
		if c.IsKilled() {
			return false
		}
		select {
		case <-ctx.Done():
			return false
		default:
		}
		c.mu.Lock()
		if c.approved[key] {
			c.mu.Unlock()
			return true
		}
		if c.denied[key] {
			c.mu.Unlock()
			return false
		}
		c.mu.Unlock()
		time.Sleep(75 * time.Millisecond)
	}
}

// Approve lets a gated agent proceed (key "target@level" or target-only).
func (c *Control) Approve(key string, actor string) {
	c.mu.Lock()
	c.approved[key] = true
	c.pending[key] = false
	c.mu.Unlock()
	c.audit(actor, "approve", key, "allow", "approved by operator")
	c.state.Push(types.Event{Kind: "approval", AgentID: "orchestrator", Target: key,
		Message: "approved: " + key})
}

// Deny permanently skips a gate.
func (c *Control) Deny(key string, actor string) {
	c.mu.Lock()
	c.denied[key] = true
	c.pending[key] = false
	c.mu.Unlock()
	c.audit(actor, "deny", key, "deny", "denied by operator")
	c.state.Push(types.Event{Kind: "approval", AgentID: "orchestrator", Target: key,
		Message: "denied: " + key})
}

// Pending lists gate keys currently awaiting approval (for the API/dashboard).
func (c *Control) Pending() []ApprovalRequest {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]ApprovalRequest, 0, len(c.pending))
	for k := range c.pending {
		_, lvl := splitKey(k)
		out = append(out, ApprovalRequest{Key: k, Target: k, Level: lvl, At: time.Now()})
	}
	return out
}

func (c *Control) audit(actor, action, target, decision, reason string) {
	if c.state != nil && c.state.store != nil {
		_ = c.state.store.RecordAudit(store.AuditEntry{
			At: time.Now(), Actor: actor, Action: action,
			Target: target, Decision: decision, Reason: reason,
		})
	}
}

func splitKey(key string) (string, int) {
	for i := len(key) - 1; i >= 0; i-- {
		if key[i] == '@' {
			lvl, _ := strconv.Atoi(key[i+1:])
			return key[:i], lvl
		}
	}
	return key, 0
}
