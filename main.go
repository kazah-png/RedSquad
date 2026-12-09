// redsquad — agentic red-team orchestration framework.
// Launch:  go run . --demo
// Then open: http://localhost:8080
package main

import (
	"context"
	"flag"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"redsquad/internal/dashboard"
	"redsquad/internal/engine"
	"redsquad/internal/report"
	"redsquad/internal/types"
)

func main() {
	port := flag.String("port", "8080", "dashboard http port")
	agents := flag.Int("agents", 30, "number of agents to spawn")
	maxLevel := flag.Int("maxlevel", 7, "highest capability level")
	demo := flag.Bool("demo", true, "run a demo engagement against a lab target")
	targetAddr := flag.String("target", "https://lab.local/app", "target address")
	targetKind := flag.String("kind", "web", "target kind: web|network|binary|service|cloud")
	pacing := flag.Int("pacing", 0, "ms delay between agent actions (stealth)")
	tool := flag.String("tool", "", "external offensive tool to invoke (exetool), e.g. hydra")
	toolargs := flag.String("toolargs", "", "comma-separated args for -tool")
	timeout := flag.Duration("timeout", 90*time.Second, "engagement timeout")
	list := flag.Bool("list", false, "print the arsenal inventory and exit")
	flag.Parse()

	if *list {
		fmt.Print(engine.Catalog(engine.BuiltinPlugins()))
		return
	}

	engine.Pacing = time.Duration(*pacing) * time.Millisecond

	// Authorization / rules of engagement — required for any target.
	auth := types.Authorization{
		Owner:        "operator",
		Scope:        []string{*targetAddr},
		Start:        time.Now().Add(-time.Minute),
		End:          time.Now().Add(2 * time.Hour),
		MaxSeverity:  types.SevHigh,
		NoPersistence: true,
	}
	if !auth.Valid() {
		fmt.Println("err: authorization window invalid")
		os.Exit(1)
	}

	target := &types.Target{
		ID: "LAB-1", Name: "operator lab", Kind: types.TargetKind(*targetKind),
		Addr: *targetAddr, Auth: auth, AgentCount: *agents, MaxLevel: *maxLevel,
		Tool: *tool, ToolArgs: splitArgs(*toolargs),
	}

	state := engine.NewState()
	reg := engine.BuiltinPlugins()
	orch := engine.NewOrchestrator(state, reg)

	// dashboard (streams events via SSE) in the background.
	index, _ := os.ReadFile("web/index.html")
	if len(index) == 0 {
		index = []byte("<html><body><h1>redsquad</h1><p>dashboard requires web/index.html</p></body></html>")
	}
	dash := dashboard.NewServer(state, index)
	go func() {
		fmt.Printf("[+] dashboard on http://localhost:%s\n", *port)
		_ = http.ListenAndServe(":"+*port, dash.Handler())
	}()

	// run the engagement
	fmt.Printf("[+] deploying %d agents (max level %d) on %s\n", *agents, *maxLevel, *targetAddr)
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()

	if *demo {
		_ = orch.Run(ctx, target)
	}

	// report
	fs, ag, _ := state.Snapshot()
	md := report.Markdown(fs, ag, *targetAddr)
	_ = os.WriteFile("report.md", []byte(md), 0o644)
	_ = state.Save("data/engagement.json")
	_ = os.WriteFile("report.html", []byte(report.HTML(fs, ag, *targetAddr)), 0o644)
	fmt.Printf("[+] done: %d findings -> report.md / report.html / data/engagement.json\n", len(fs))
}

// splitArgs splits a comma-separated flag value into non-empty args.
func splitArgs(s string) []string {
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if strings.TrimSpace(p) != "" {
			out = append(out, strings.TrimSpace(p))
		}
	}
	return out
}
