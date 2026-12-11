// redsquad — agentic red-team orchestration framework.
// Launch:  go run . --demo
// Then open: http://localhost:8080
package main

import (
	"crypto/subtle"
	_ "embed" // dashboard assets compiled into the binary
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"time"

	"redsquad/internal/dashboard"
	"redsquad/internal/engine"
	"redsquad/internal/report"
	"redsquad/internal/store"
	"redsquad/internal/types"
	"redsquad/internal/vulnlab"
)

// Version is the semantic version of the build. It is a var so release tooling
// can inject a value via ldflags (-X main.Version=...).
var Version = "1.0.0"

//go:embed web/index.html
var indexEmbed []byte

func main() {
	port := flag.String("port", "8080", "dashboard http port")
	agents := flag.Int("agents", 30, "number of agents to spawn")
	maxLevel := flag.Int("maxlevel", 7, "highest capability level")
	demo := flag.Bool("demo", true, "run a demo engagement against a lab target")
	targetAddr := flag.String("target", "https://lab.local/app", "target address (single)")
	targetKind := flag.String("kind", "web", "target kind (single): web|network|binary|service|cloud")
	targets := flag.String("targets", "", "comma-separated multiple targets (multi-target mode)")
	kinds := flag.String("kinds", "", "comma-separated kinds, parallel to -targets")
	pacing := flag.Int("pacing", 0, "ms extra delay between agent actions")
	profile := flag.String("profile", "default", "pacing profile: default|fast|stealth")
	tool := flag.String("tool", "", "external offensive tool to invoke (exetool), e.g. hydra")
	toolargs := flag.String("toolargs", "", "comma-separated args for -tool")
	timeout := flag.Duration("timeout", 90*time.Second, "engagement timeout")
	dbPath := flag.String("db", "data/redsquad.db", "sqlite history database")
	configPath := flag.String("config", "", "path to a JSON campaign file (overrides single-target flags)")
	owner := flag.String("owner", "operator", "RoE owner")
	maxSev := flag.String("maxsev", "high", "RoE max severity: info|low|medium|high|critical")
	noPersistence := flag.Bool("no-persistence", true, "RoE: forbid persistence/lateral (L7 refuses unless false)")
	exportPrefix := flag.String("export", "", "write consolidated findings to <prefix>.json and <prefix>.csv (from SQLite history)")
	list := flag.Bool("list", false, "print the arsenal inventory and exit")
	version := flag.Bool("version", false, "print build version and exit")
	headless := flag.Bool("headless", false, "run without the dashboard; exit after the engagement (for scripts/CI)")
	bind := flag.String("bind", "127.0.0.1", "dashboard listen address (0.0.0.0 to expose on the network)")
	auth := flag.String("auth", "", "dashboard basic auth as user:pass (recommended when binding 0.0.0.0)")
	concurrency := flag.Int("concurrency", 0, "max agents running simultaneously per target (0 = unlimited)")
	cvefile := flag.String("cvefile", "", "JSON file of extra CVE signatures (feed without rebuilding)")
	iocfile := flag.String("iocfile", "", "JSON file of extra IOC indicators (feed without rebuilding)")
	checkConfig := flag.Bool("check-config", false, "validate -config / RoE and exit (no run)")
	approvals := flag.Bool("approvals", false, "human-in-the-loop approval gate before intrusive levels")
	dryrun := flag.Bool("dryrun", false, "simulate the full engagement without contacting targets")
	dryrunPre := flag.Bool("dry-run", false, "preflight only: validate config/RoE/tools, print summary, exit (0 ok / 1 fail), no agents, no network")
	gateLevel := flag.Int("gatelevel", 5, "approval gate threshold (levels >= this need approval when -approvals)")
	selfhost := flag.Bool("selfhost-lab", false, "spin up an internal vulnerable lab target, scan it, then exit (demo)")
	selfhostPort := flag.Int("selfhost-port", 8087, "port for --selfhost-lab (0 = ephemeral)")
	diffPaths := flag.String("diff", "", "compare two export JSON files (prev,next) and print deltas; exit")
	outdir := flag.String("outdir", ".", "directory for report.md/html, engagement.json and -export files")
	flag.Parse()

	if *version {
		fmt.Printf("redsquad %s\n", Version)
		return
	}
	if *list {
		fmt.Print(engine.Catalog(engine.BuiltinPlugins()))
		return
	}
	if *diffPaths != "" {
		parts := strings.SplitN(*diffPaths, ",", 2)
		if len(parts) != 2 {
			fmt.Println("err: -diff expects prev,next")
			os.Exit(1)
		}
		prev, err := report.ReadExport(parts[0])
		if err != nil {
			fmt.Println("err: prev: " + err.Error())
			os.Exit(1)
		}
		next, err := report.ReadExport(parts[1])
		if err != nil {
			fmt.Println("err: next: " + err.Error())
			os.Exit(1)
		}
		d := report.Diff(prev, next)
		fmt.Printf("diff: prev=%d next=%d | +%d added -%d removed %d sev-changed\n",
			len(prev), len(next), len(d.Added), len(d.Removed), len(d.SeverityChanged))
		for _, f := range d.Added {
			fmt.Printf("  + [%s] %s (%s) %s\n", f.Severity, f.Title, f.Tech, f.Target)
		}
		for _, f := range d.Removed {
			fmt.Printf("  - [%s] %s (%s) %s\n", f.Severity, f.Title, f.Tech, f.Target)
		}
		for id, sc := range d.SeverityChanged {
			fmt.Printf("  ~ %s: %s\n", id, sc)
		}
		return
	}

	if _, err := engine.SetPacing(*profile, time.Duration(*pacing)*time.Millisecond); err != nil {
		fmt.Println("err: " + err.Error())
		os.Exit(1)
	}
	if *cvefile != "" {
		if n, err := engine.LoadTemplateFile(*cvefile); err != nil {
			fmt.Println("err: cvefile: " + err.Error())
			os.Exit(1)
		} else {
			fmt.Printf("[+] loaded %d CVE signatures from %s\n", n, *cvefile)
		}
	}
	if *iocfile != "" {
		if n, err := engine.LoadIOCFile(*iocfile); err != nil {
			fmt.Println("err: iocfile: " + err.Error())
			os.Exit(1)
		} else {
			fmt.Printf("[+] loaded %d IOCs from %s\n", n, *iocfile)
		}
	}

	// Authorization / rules of engagement — required for any target. When a
	// campaign file (-config) is given it owns the RoE + target list; otherwise
	// the standalone flags drive a single/multi-target run.
	var targetList []*types.Target
	if *configPath != "" {
		cfg, err := loadConfig(*configPath)
		if err != nil {
			fmt.Println("err: " + err.Error())
			os.Exit(1)
		}
		if cfg.Timeout != "" {
			if d, e := time.ParseDuration(cfg.Timeout); e == nil {
				timeout = &d
			}
		}
		if cfg.Profile != "" || cfg.Pacing != "" {
			name := cfg.Profile
			if name == "" {
				name = "default"
			}
			var extra time.Duration
			if cfg.Pacing != "" {
				if d, e := time.ParseDuration(cfg.Pacing); e == nil {
					extra = d
				}
			}
			if _, e := engine.SetPacing(name, extra); e != nil {
				fmt.Println("err: " + e.Error())
				os.Exit(1)
			}
		}
		auth, err := cfg.Authorization(time.Now())
		if err != nil {
			fmt.Println("err: " + err.Error())
			os.Exit(1)
		}
		targetList = cfg.BuildTargets(auth)
	} else {
		sev, err := parseSeverity(*maxSev)
		if err != nil {
			fmt.Println("err: " + err.Error())
			os.Exit(1)
		}
		scope := []string{*targetAddr}
		if ts := splitArgs(*targets); len(ts) > 0 {
			scope = ts // multi-target mode auto-scopes the named targets
		}
		auth := types.Authorization{
			Owner:         *owner,
			Scope:         scope,
			Start:         time.Now().Add(-time.Minute),
			End:           time.Now().Add(2 * time.Hour),
			MaxSeverity:   sev,
			NoPersistence: *noPersistence,
		}
		if !auth.Valid() {
			fmt.Println("err: authorization window invalid")
			os.Exit(1)
		}
		// Build the target list (multi-target supported).
		targetList = buildTargets(*targets, *kinds, *targetAddr, *targetKind, auth, *agents, *maxLevel, *tool, splitArgs(*toolargs))
	}

	// --dry-run preflight: validate RoE + configured tool binaries, print a
	// summary and exit without spawning agents or touching the network.
	if *dryrunPre {
		if !preflight(targetList) {
			os.Exit(1)
		}
		return
	}

	if *selfhost {
		lab, err := vulnlab.Start(*selfhostPort)
		if err != nil {
			fmt.Println("err: selfhost lab: " + err.Error())
			os.Exit(1)
		}
		defer lab.Close()
		sev, _ := parseSeverity(*maxSev)
		auth := types.Authorization{
			Owner: *owner, Scope: []string{lab.URL},
			Start: time.Now().Add(-time.Minute), End: time.Now().Add(2 * time.Hour),
			MaxSeverity: sev, NoPersistence: *noPersistence,
		}
		targetList = []*types.Target{{ID: "TGT-LAB", Name: "selfhost-lab", Kind: types.KindWeb,
			Addr: lab.URL, Auth: auth, AgentCount: *agents, MaxLevel: *maxLevel}}
		fmt.Printf("[+] selfhost lab up at %s (loopback, authorized)\n", lab.URL)
	}

	if *checkConfig {
		inScope, outScope := 0, 0
		for _, t := range targetList {
			if engine.InScope(t.Addr, t.Auth.Scope) {
				inScope++
			} else {
				outScope++
			}
		}
		sev := "?"
		np := true
		if len(targetList) > 0 {
			sev = string(targetList[0].Auth.MaxSeverity)
			np = targetList[0].Auth.NoPersistence
		}
		fmt.Printf("config check: %d target(s), %d in-scope, %d out-of-scope | maxseverity=%s no_persistence=%v\n",
			len(targetList), inScope, outScope, sev, np)
		for _, t := range targetList {
			flag := "ok"
			if !engine.InScope(t.Addr, t.Auth.Scope) {
				flag = "OUT-OF-SCOPE"
			}
			fmt.Printf("  - %s [%s] %s\n", t.Addr, t.Kind, flag)
		}
		if outScope > 0 {
			fmt.Println("config check: FAIL (targets outside declared scope will be refused)")
			os.Exit(1)
		}
		fmt.Println("config check: ok")
		return
	}

	engine.SetDryRun(*dryrun)

	state := engine.NewState()
	reg := engine.BuiltinPlugins()
	orch := engine.NewOrchestrator(state, reg)
	orch.SetConcurrency(*concurrency)
	ctrl := orch.Control()
	ctrl.SetApprovals(*approvals, *gateLevel)

	// SQLite history: survives restarts and feeds the interactive charts.
	_ = os.MkdirAll("data", 0o755)
	st, err := store.Open(*dbPath)
	if err != nil {
		fmt.Printf("[!] db unavailable (%v); continuing in-memory only\n", err)
		st = nil
	}
	if st != nil {
		defer st.Close()
		state.UseStore(st)
	}

	// dashboard (streams events via SSE) in the background. The UI is embedded
	// into the binary (see //go:embed above) so the shipped build is self-contained.
	dash := dashboard.NewServer(state, indexEmbed)
	if st != nil {
		dash.UseStore(st)
	}
	dash.UseControl(ctrl)
	serveErr := make(chan error, 1)
	var handler http.Handler = dash.Handler()
	if *auth != "" {
		handler = basicAuth(handler, *auth)
	}
	if *headless {
		fmt.Printf("[+] headless mode: dashboard disabled\n")
	} else {
		addr := *bind + ":" + *port
		go func() {
			fmt.Printf("[+] dashboard on http://%s%s\n", addr, authSuffix(*auth))
			serveErr <- http.ListenAndServe(addr, handler)
		}()
	}

	// run the engagement
	for _, tt := range targetList {
		n := tt.AgentCount
		if n <= 0 {
			n = 30
		}
		label := tt.Name
		if label == "" {
			label = tt.Addr
		}
		fmt.Printf("[+] deploying %d agents (max level %d) on %s [%s]\n", n, tt.MaxLevel, label, tt.Kind)
	}
	ctx, cancel := ctrl.EngagementContext(*timeout) // Stop()/Kill()/timeout can end it
	defer cancel()

	if *demo && len(targetList) > 0 {
		if len(targetList) > 1 {
			_ = orch.RunMany(ctx, targetList)
		} else {
			_ = orch.Run(ctx, targetList[0])
		}
	}

	// report
	reportTarget := *targetAddr
	switch {
	case len(targetList) == 1:
		reportTarget = targetList[0].Addr
	case len(targetList) > 1:
		reportTarget = fmt.Sprintf("multi-target (%d targets, via %s)", len(targetList), *configPath)
	}
	fs, ag, _ := state.Snapshot()
	md := report.Markdown(fs, ag, reportTarget)
	_ = os.MkdirAll(*outdir, 0o755)
	_ = os.MkdirAll(filepath.Join(*outdir, "data"), 0o755)
	_ = os.WriteFile(filepath.Join(*outdir, "report.md"), []byte(md), 0o644)
	_ = state.Save(filepath.Join(*outdir, "data", "engagement.json"))
	_ = os.WriteFile(filepath.Join(*outdir, "report.html"), []byte(report.HTML(fs, ag, reportTarget)), 0o644)
	if *exportPrefix != "" && st != nil {
		if all, e := st.Findings(); e == nil {
			_ = os.WriteFile(filepath.Join(*outdir, *exportPrefix+".json"), report.JSON(all), 0o644)
			_ = os.WriteFile(filepath.Join(*outdir, *exportPrefix+".csv"), report.CSV(all), 0o644)
			fmt.Printf("[+] export: %d findings -> %s/%s.json / %s.csv\n", len(all), *outdir, *exportPrefix, *exportPrefix)
		} else {
			fmt.Printf("[!] export skipped: %v\n", e)
		}
		// static audit export (Markdown + JSON) from the immutable trail
		if audit, e := st.Audit(); e == nil {
			_ = os.WriteFile(filepath.Join(*outdir, *exportPrefix+"-audit.json"), report.AuditJSON(audit), 0o644)
			_ = os.WriteFile(filepath.Join(*outdir, *exportPrefix+"-audit.md"), []byte(report.AuditMarkdown(audit)), 0o644)
			fmt.Printf("[+] audit export: %d gov rows -> %s/%s-audit.json / -audit.md\n", len(audit), *outdir, *exportPrefix)
		}
	}
	fmt.Printf("[+] done: %d findings (%d targets) -> %s/report.md / report.html / data/engagement.json\n", len(fs), len(targetList), *outdir)

	if *headless {
		fmt.Println("[+] done: returning (headless)")
		return
	}
	// Keep the dashboard up so the engagement/history can be reviewed live
	// (charts are backed by SQLite and survive restarts). Ctrl+C to exit.
	fmt.Printf("[+] dashboard staying up for review on http://localhost:%s (Ctrl+C to stop)\n", *port)
	interrupt := make(chan os.Signal, 1)
	signal.Notify(interrupt, os.Interrupt)
	select {
	case <-interrupt:
		fmt.Println("[+] shutdown")
	case err := <-serveErr:
		if err != nil {
			fmt.Printf("[!] dashboard stopped: %v\n", err)
		}
	}
}

// basicAuth wraps a handler with HTTP Basic auth (user:pass from -auth).
func basicAuth(next http.Handler, creds string) http.Handler {
	user, pass, _ := strings.Cut(creds, ":")
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, p, ok := r.BasicAuth()
		if !ok || u != user || subtle.ConstantTimeCompare([]byte(p), []byte(pass)) != 1 {
			w.Header().Set("WWW-Authenticate", `Basic realm="redsquad"`)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func authSuffix(a string) string {
	if a != "" {
		return " (auth enabled)"
	}
	return ""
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

// buildTargets assembles the target list: multi-target mode from -targets/-kinds,
// or a single target from -target/-kind.
func buildTargets(targetsStr, kindsStr, addr, kind string,
	auth types.Authorization, agents, maxLevel int, tool string, toolargs []string) []*types.Target {

	ts := splitArgs(targetsStr)
	if len(ts) == 0 {
		return []*types.Target{{
			ID: "TGT-1", Kind: types.TargetKind(kind), Addr: addr,
			Auth: auth, AgentCount: agents, MaxLevel: maxLevel,
			Tool: tool, ToolArgs: toolargs,
		}}
	}
	ks := splitArgs(kindsStr)
	out := make([]*types.Target, 0, len(ts))
	for i, a := range ts {
		k := "web"
		if i < len(ks) && ks[i] != "" {
			k = ks[i]
		}
		out = append(out, &types.Target{
			ID: fmt.Sprintf("TGT-%d", i+1), Kind: types.TargetKind(k), Addr: a,
			Auth: auth, AgentCount: agents, MaxLevel: maxLevel,
			Tool: tool, ToolArgs: toolargs,
		})
	}
	return out
}

// preflight runs the --dry-run phase: it validates the RoE window + scope for
// every target and checks that any configured --tool binaries exist on the
// PATH, printing a summary. It never spawns agents or makes network calls.
func preflight(targets []*types.Target) bool {
	ok := true
	fmt.Println("[dry-run] preflight")
	if len(targets) == 0 {
		fmt.Println("[dry-run]   WARN no targets configured")
	}
	for _, t := range targets {
		if msg := engine.CheckTarget(t); msg != "" {
			fmt.Printf("[dry-run]   FAIL %s [%s]: %s\n", t.Addr, t.Kind, msg)
			ok = false
		} else {
			fmt.Printf("[dry-run]   OK   %s [%s] level<=%d agents=%d%s\n",
				t.Addr, t.Kind, t.MaxLevel, t.AgentCount, roeSummary(t))
		}
		if t.Tool != "" {
			p, err := exec.LookPath(t.Tool)
			if err != nil {
				fmt.Printf("[dry-run]   FAIL tool %q not found in PATH\n", t.Tool)
				ok = false
			} else {
				fmt.Printf("[dry-run]   OK   tool %q -> %s\n", t.Tool, p)
			}
		}
	}
	if ok {
		fmt.Printf("[dry-run] preflight passed: %d target(s) authorized, no network contacted\n", len(targets))
	} else {
		fmt.Println("[dry-run] preflight FAILED — refusing to run")
	}
	return ok
}

// roeSummary prints the enforcement knobs for a target's summary line.
func roeSummary(t *types.Target) string {
	return fmt.Sprintf(" maxsev=%s persistence=%v", t.Auth.MaxSeverity, !t.Auth.NoPersistence)
}
