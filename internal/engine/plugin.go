// Package engine hosts the orchestrator, agents and tool plugins.
package engine

import (
	"context"
	"redsquad/internal/types"
	"time"
)

// Result is what a plugin produces.
type Result struct {
	Title    string
	Detail   string
	Severity types.Severity
	Evidence []string
	Tech     string
}

// Plugin is a loadable tool an agent can run at/above a level.
type Plugin interface {
	Name() string        // unique plugin name
	MinLevel() int       // minimum agent level required
	Supported(k types.TargetKind) bool
	Run(ctx context.Context, t *types.Target, ev func(types.Event)) (*Result, error)
}

// registry of plugins by name.
type registry struct {
	byName map[string]Plugin
	byLevel map[int][]Plugin
}

func newRegistry() *registry {
	return &registry{byName: map[string]Plugin{}, byLevel: map[int][]Plugin{}}
}

func (r *registry) Add(p Plugin) {
	r.byName[p.Name()] = p
	for _, l := range []int{p.MinLevel()} {
		r.byLevel[l] = append(r.byLevel[l], p)
	}
}

func (r *registry) AtLevel(level int) []Plugin {
	out := make([]Plugin, 0)
	for l := 1; l <= level; l++ {
		for _, p := range r.byLevel[l] {
			out = append(out, p)
		}
	}
	return out
}

func (r *registry) Get(name string) (Plugin, bool) {
	p, ok := r.byName[name]
	return p, ok
}

// BuiltinPlugins returns the default plugin set.
func BuiltinPlugins() *registry {
	r := newRegistry()
	r.Add(&simPlugin{name: "portscan", level: 1}) // placeholder; real implementations come next
	r.Add(&simPlugin{name: "httprobe", level: 1})
	r.Add(&simPlugin{name: "dns", level: 1})
	r.Add(&simPlugin{name: "dirb", level: 2})
	r.Add(&simPlugin{name: "nmap", level: 2})
	r.Add(&simPlugin{name: "fuzz", level: 4})
	r.Add(&simPlugin{name: "nuclei", level: 4})
	r.Add(&simPlugin{name: "exploit", level: 5})
	r.Add(&simPlugin{name: "revpe", level: 3}) // static RE of binaries (stub)
	return r
}

// simPlugin is a placeholder generator so the dashboard/UI works end-to-end
// before real tools are wired in (see next phase).
type simPlugin struct {
	name  string
	level int
}

func (p *simPlugin) Name() string    { return p.name }
func (p *simPlugin) MinLevel() int   { return p.level }
func (p *simPlugin) Supported(k types.TargetKind) bool { return true }

func (p *simPlugin) Run(_ context.Context, t *types.Target, ev func(types.Event)) (*Result, error) {
	time.Sleep(60 * time.Millisecond)
	ev(types.Event{Kind: "scan", AgentID: "?", Level: p.level, Target: t.Addr,
		Message: "plugin " + p.name + " probing " + t.Addr})
	return &Result{Title: p.name + " sweep", Detail: "scanned " + t.Addr,
		Severity: types.SevInfo, Tech: p.name}, nil
}
