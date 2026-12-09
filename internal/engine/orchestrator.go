package engine

import (
	"context"
	"fmt"
	"redsquad/internal/types"
	"sync"
)

// Orchestrator runs the target's agent squad against its target.
type Orchestrator struct {
	state *State
	reg   *registry
}

func NewOrchestrator(state *State, reg *registry) *Orchestrator {
	return &Orchestrator{state: state, reg: reg}
}

// Run validates the RoE then launches `Target.AgentCount` agents, each stepping
// capability levels 1..MaxLevel. Blocks until all agents finish or ctx cancel.
func (o *Orchestrator) Run(ctx context.Context, t *types.Target) error {
	if !t.Auth.Valid() {
		return fmt.Errorf("target %s is not authorized (missing/expired RoE); refusing all agents", t.ID)
	}
	count := t.AgentCount
	if count <= 0 {
		count = 30
	}
	// every agent is bound to the same authorization gate up-front.
	o.state.Push(types.Event{Kind: "level", AgentID: "orchestrator", Target: t.Addr,
		Message: fmt.Sprintf("deploying %d agents (max level %d) on %s", count, t.MaxLevel, t.Addr)})

	var wg sync.WaitGroup
	for i := 1; i <= count; i++ {
		aid := fmt.Sprintf("A%02d", i)
		o.state.SetAgent(aid, "online")
		agent := &Agent{
			ID:     aid,
			Level:  t.MaxLevel,
			target: t,
			reg:    o.reg,
			send: func(e types.Event, f *types.Finding) { o.state.Push(e) },
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			agent.run(ctx, o.state)
			o.state.SetAgent(aid, "done")
		}()
	}
	wg.Wait()
	o.state.Push(types.Event{Kind: "done", AgentID: "orchestrator", Target: t.Addr,
		Message: "all agents finished"})
	return nil
}
