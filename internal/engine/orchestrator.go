package engine

import (
	"context"
	"fmt"
	"redsquad/internal/types"
	"sync"
)

// Orchestrator runs the agent squad(s) against its target(s) and keeps a global
// counter so agent IDs stay unique across multiple targets.
type Orchestrator struct {
	state *State
	reg   *registry
	mu    sync.Mutex
	next  int
	conc  chan struct{} // semaphore; nil = unlimited concurrency
	ctrl  *Control
}

func NewOrchestrator(state *State, reg *registry) *Orchestrator {
	return &Orchestrator{state: state, reg: reg, next: 0, ctrl: NewControl(state)}
}

// Control exposes the approval gate + kill switch to main/dashboard.
func (o *Orchestrator) Control() *Control { return o.ctrl }

// Kill aborts every agent immediately (Kill Switch).
func (o *Orchestrator) Kill(reason string) { o.ctrl.Kill(reason) }

// SetConcurrency caps how many agents run simultaneously per target. n<=0 = unlimited.
func (o *Orchestrator) SetConcurrency(n int) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if n <= 0 {
		o.conc = nil
		return
	}
	o.conc = make(chan struct{}, n)
}

// agentID returns the next globally-unique agent id.
func (o *Orchestrator) agentID() string {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.next++
	return fmt.Sprintf("A%02d", o.next)
}

// valid returns a RoE refusal message, or "" if the target is authorized. It
// proves both the authorization window AND that the address sits inside the
// declared scope — a valid window alone is never enough.
func valid(t *types.Target) string {
	if !t.Auth.Valid() {
		return fmt.Sprintf("target %s is not authorized (missing/expired RoE); refusing all agents", t.ID)
	}
	if !InScope(t.Addr, t.Auth.Scope) {
		return fmt.Sprintf("target %s (%s) is OUTSIDE declared scope; refusing all agents", t.ID, t.Addr)
	}
	return ""
}

// CheckTarget audits a target against the strict RoE middleware and returns a
// refusal message, or an empty string if the target may be engaged.
func CheckTarget(t *types.Target) string {
	if msg := valid(t); msg != "" {
		return msg
	}
	if ok, reason := CheckAction(t.Addr, t.Auth); !ok {
		return fmt.Sprintf("target %s refused: %s", t.ID, reason)
	}
	return ""
}

// runTarget spawns the target's agents (goroutines) into the shared state.
func (o *Orchestrator) runTarget(ctx context.Context, t *types.Target, wg *sync.WaitGroup) {
	count := t.AgentCount
	if count <= 0 {
		count = 30
	}
	o.state.Push(types.Event{Kind: "level", AgentID: "orchestrator", Target: t.Addr,
		Message: fmt.Sprintf("deploying %d agents (max level %d) on %s", count, t.MaxLevel, t.Addr)})
	for i := 0; i < count; i++ {
		aid := o.agentID()
		o.state.SetAgent(aid, "online")
		agent := &Agent{
			ID:     aid,
			Level:  t.MaxLevel,
			target: t,
			reg:    o.reg,
			send:   func(e types.Event, _ *types.Finding) { o.state.Push(e) },
			ctrl:   o.ctrl,
		}
		wg.Add(1)
		go func(a string) {
			defer wg.Done()
			if o.conc != nil {
				o.conc <- struct{}{}
				defer func() { <-o.conc }()
			}
			agent.run(ctx, o.state)
			o.state.SetAgent(a, "done")
		}(aid)
	}
}

// Run validates the RoE and runs a single target's squad.
func (o *Orchestrator) Run(ctx context.Context, t *types.Target) error {
	if msg := valid(t); msg != "" {
		return fmt.Errorf("%s", msg)
	}
	var wg sync.WaitGroup
	o.runTarget(ctx, t, &wg)
	wg.Wait()
	o.state.Push(types.Event{Kind: "done", AgentID: "orchestrator", Target: t.Addr,
		Message: "all agents finished on " + t.Addr})
	return nil
}

// RunMany coordinates several targets of possibly different kinds at once,
// over a single shared state/dashboard. Every target is RoE-validated.
func (o *Orchestrator) RunMany(ctx context.Context, targets []*types.Target) error {
	var wg sync.WaitGroup
	for _, t := range targets {
		if msg := valid(t); msg != "" {
			o.state.Push(types.Event{Kind: "error", AgentID: "orchestrator", Target: t.Addr, Message: msg})
			continue
		}
		wg.Add(1)
		go func(tt *types.Target) {
			defer wg.Done()
			o.runTarget(ctx, tt, &wg)
		}(t)
	}
	wg.Wait()
	o.state.Push(types.Event{Kind: "done", AgentID: "orchestrator", Target: "ALL",
		Message: "all targets finished"})
	return nil
}
