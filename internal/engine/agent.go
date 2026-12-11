package engine

import (
	"context"
	"fmt"
	"redsquad/internal/types"
	"time"
)

// Agent is one autonomous worker. It steps up capability levels 1..MaxLevel,
// runs the plugins available at each level, and reports findings.
type Agent struct {
	ID     string
	Level  int
	target *types.Target
	reg    *registry
	send   func(types.Event, *types.Finding)
	ctrl   *Control
}

// run executes the agent loop against a target.
func (a *Agent) run(ctx context.Context, state *State) {
	a.send(types.Event{Kind: "start", Level: a.Level, Target: a.target.Addr,
		Message: "agent " + a.ID + " online"}, nil)

	prof := ActiveProfile()
	lvl := 1
	seen := map[string]bool{}
	for lvl <= a.target.MaxLevel {
		if err := ctx.Err(); err != nil {
			return
		}
		if a.ctrl != nil && !a.ctrl.Gate(ctx, a.target.Addr, lvl, a.ID) {
			return // denied / killed at gate
		}
		plugins := a.reg.AtLevel(lvl)
		a.send(types.Event{Kind: "level", Level: lvl, Target: a.target.Addr,
			Message: fmt.Sprintf("agent %s at capability level %d", a.ID, lvl)}, nil)

		// run every tool unlocked at this level (deduplicated), if it supports
		// this target kind.
		for _, p := range plugins {
			if seen[p.Name()] {
				continue
			}
			seen[p.Name()] = true
			if !p.Supported(a.target.Kind) {
				continue
			}
			ev := func(e types.Event) {
				e.AgentID = a.ID
				e.Level = lvl
				e.Target = a.target.Addr
				a.send(e, nil)
			}
			// Dry-run: simulate the tool without touching the target. The agent still
			// walks the ladder and gates, so the audit trail and approval flow are
			// exercised end-to-end without launching real commands.
			if IsDryRun() {
				ev(types.Event{Kind: "simulated", Message: "dry-run: simulated " + p.Name() + " (no target contact)"})
				continue
			}
			res, _ := runWithRetry(ctx, p, a.target, ev, prof)
			if res != nil {
				f := &types.Finding{
					ID:      a.ID + "-" + fmt.Sprint(time.Now().UnixNano()),
					AgentID: a.ID, Target: a.target.Addr, Level: lvl, Title: res.Title,
					Detail: res.Detail, Severity: res.Severity,
					Tech: res.Tech, Evidence: res.Evidence, At: time.Now(),
				}
				// respect RoE max severity
				if res.Severity.Rank() <= a.target.Auth.MaxSeverity.Rank() {
					state.AddFinding(f)
					a.send(types.Event{Kind: "finding", Level: lvl, Target: a.target.Addr,
						Message: "[" + string(res.Severity) + "] " + res.Title,
						Sev:     res.Severity}, f)
				}
			}
		}
		time.Sleep(prof.nextDelay())
		lvl++
	}

	a.send(types.Event{Kind: "done", Level: a.level(), Target: a.target.Addr,
		Message: "agent " + a.ID + " finished at level " + fmt.Sprint(a.level())}, nil)
}

func (a *Agent) level() int { return a.Level }
