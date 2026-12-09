package engine

import (
	"context"
	"fmt"
	"redsquad/internal/types"
	"time"
)

// Pacing adds a per-action delay (+ a variable jitter) across agents so a
// large squad does not hammer a lab target. Set it (ms) via --pacing.
var Pacing time.Duration

// Agent is one autonomous worker. It steps up capability levels 1..MaxLevel,
// runs the plugins available at each level, and reports findings.
type Agent struct {
	ID     string
	Level  int
	target *types.Target
	reg    *registry
	send   func(types.Event, *types.Finding)
}

// run executes the agent loop against a target.
func (a *Agent) run(ctx context.Context, state *State) {
	a.send(types.Event{Kind: "start", Level: a.Level, Target: a.target.Addr,
		Message: "agent " + a.ID + " online"}, nil)

	lvl := 1
	seen := map[string]bool{}
	for lvl <= a.target.MaxLevel {
		if err := ctx.Err(); err != nil {
			return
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
			res, _ := p.Run(ctx, a.target, ev)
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
		d := 150*time.Millisecond + Pacing
		d += time.Duration(time.Now().UnixNano()&0x7f) * time.Millisecond // jitter
		time.Sleep(d)
		lvl++
	}

	a.send(types.Event{Kind: "done", Level: a.level(), Target: a.target.Addr,
		Message: "agent " + a.ID + " finished at level " + fmt.Sprint(a.level())}, nil)
}

func (a *Agent) level() int { return a.Level }
