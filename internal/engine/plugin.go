// Package engine hosts the orchestrator, agents and tool plugins.
package engine

import (
	"context"
	"fmt"
	"sort"
	"strings"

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
	Name() string  // unique plugin name
	MinLevel() int // minimum agent level required
	Supported(k types.TargetKind) bool
	Run(ctx context.Context, t *types.Target, ev func(types.Event)) (*Result, error)
}

// registry of plugins by name.
type registry struct {
	byName  map[string]Plugin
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

// List returns all registered plugins, sorted by level then name.
func (r *registry) List() []Plugin {
	ps := make([]Plugin, 0, len(r.byName))
	for _, p := range r.byName {
		ps = append(ps, p)
	}
	sort.Slice(ps, func(i, j int) bool {
		if ps[i].MinLevel() != ps[j].MinLevel() {
			return ps[i].MinLevel() < ps[j].MinLevel()
		}
		return ps[i].Name() < ps[j].Name()
	})
	return ps
}

// Catalog returns a human-readable arsenal listing.
func Catalog(reg *registry) string {
	var b strings.Builder
	b.WriteString("redsquad arsenal\n")
	for _, p := range reg.List() {
		b.WriteString(fmt.Sprintf("  L%d  %-12s supported:\n", p.MinLevel(), p.Name()))
	}
	return b.String()
}

// BuiltinPlugins returns the default plugin set.
func BuiltinPlugins() *registry {
	r := newRegistry()
	// real arsenal (levels 1..3)
	r.Add(&httpProbe{level: 1})
	r.Add(&portScan{level: 1})
	r.Add(&hashes{level: 1})
	r.Add(&dnsrec{level: 1})
	r.Add(&techDetect{level: 2})
	r.Add(&cookiecheck{level: 2})
	r.Add(&dirb{level: 2})
	r.Add(&secheaders{level: 3})
	r.Add(&methodcheck{level: 3})
	r.Add(&revPe{level: 3})
	r.Add(&ntdrv{level: 3}) // kernel/driver RE (lab, your own modules)
	r.Add(&strx{level: 3})
	r.Add(&elfre{level: 3})
	r.Add(&machore{level: 3})
	r.Add(&corscheck{level: 3})
	r.Add(&cvepath{level: 4})
	r.Add(&exportpe{level: 4})
	r.Add(&sections{level: 4})
	// active exploitation (L5, lab/authorized, RoE-gated)
	r.Add(&exetool{level: 5})
	r.Add(&labauth{level: 5})
	// advanced web exploitation (L6) — real, RoE-gated by MaxSeverity
	r.Add(&sqli{level: 6})
	r.Add(&xss{level: 6})
	r.Add(&rce{level: 6})
	// L7 — real, but RoE-gated: refuse unless NoPersistence=false and
	// MaxSeverity allows critical impact (deployment never executed).
	r.Add(&lateral{level: 7})
	r.Add(&persistence{level: 7})
	// placeholder tiers left only where no real module exists yet
	r.Add(&simPlugin{name: "fuzz", level: 4})
	r.Add(&simPlugin{name: "nuclei", level: 4})
	return r
}

// simPlugin is a placeholder generator so the dashboard/UI works end-to-end
// before real tools are wired in (see next phase).
type simPlugin struct {
	name  string
	level int
}

func (p *simPlugin) Name() string  { return p.name }
func (p *simPlugin) MinLevel() int { return p.level }

// sim plugins are placeholders for web/webapp tiers only; other target kinds
// use the real arsenal (revpe for binaries, portscan for network).
func (p *simPlugin) Supported(k types.TargetKind) bool { return k == types.KindWeb }

func (p *simPlugin) Run(_ context.Context, t *types.Target, ev func(types.Event)) (*Result, error) {
	time.Sleep(60 * time.Millisecond)
	ev(types.Event{Kind: "scan", AgentID: "?", Level: p.level, Target: t.Addr,
		Message: "plugin " + p.name + " probing " + t.Addr})
	return &Result{Title: p.name + " sweep", Detail: "scanned " + t.Addr,
		Severity: types.SevInfo, Tech: p.name}, nil
}
