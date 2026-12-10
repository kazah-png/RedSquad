# Architecture

redsquad is a self-contained Go binary. It turns a flat list of authorized
targets into a squad of autonomous agents that climb a **capability ladder**
(levels 1–7), stream every action over SSE to a live dashboard, persist
findings to SQLite, and render them into Markdown/HTML/JSON/CSV reports.

```
                  ┌────────────────────────────────────────────────┐
   operator  ──►  │  main.go: flags + campaign config (-config)     │
                  │  RoE: window + scope gate                        │
                  └───────┬────────────────────────────────────────┘
                          ▼
                  ┌────────────────┐        ┌───────────────────────┐
                  │ engine.State   │◄───────│ Orchestrator.RunMany   │
                  │ findings/events│        │ per-target RoE check   │
                  └───────┬────────┘        │ semaphore (concurrency)│
                          │                 │ spawns Agent squad      │
                          │                 └───────────┬───────────┘
                          │                             ▼
                          │                 ┌──────────────────────┐
                          │                 │ Agent.run: for lvl 1..│
                          │                 │ MaxLevel run plugins  │
                          ▼                 └───────────┬──────────┘
              ┌───────────────┐                         ▼
              │ internal/store│              ┌──────────────────────┐
              │ (SQLite, WAL) │◄─────────────│ engine.Plugin set    │
              │ history+stats │              │ (35+ real modules)   │
              └───────────────┘              └──────────────────────┘
                          │
                          ▼
              ┌───────────────────┐   ┌────────────────────┐
              │ dashboard (HTTP + │   │ internal/report    │
              │ SSE, /api/*,      │   │ md/html/json/csv   │
              │ Chart.js)         │   │ + export -e stats  │
              └───────────────────┘   └────────────────────┘
```

## Packages

| Path | Role |
|------|------|
| `main.go` | entrypoint: flags, `-config` campaign, RoE, dashboard server, run, reports |
| `config.go` | JSON campaign loader (RoE + target list, pacing profile) |
| `internal/types` | `Target`, `Authorization` (RoE), `Finding`, `Event`, `Level`, `Severity` |
| `internal/engine` | plugin registry, Agent loop, Orchestrator, State, pacing, scope, intake |
| `internal/dashboard` | HTTP + SSE streaming UI, `/api/state|history|findings` |
| `internal/report` | Markdown/HTML render + JSON/CSV export with stats |
| `internal/store` | SQLite persistence (findings/events) + aggregate queries |
| `tools/mkfeed` | build CVE/IOC feed JSON from TSV |
| `web/index.html` | dashboard (vanilla JS, Chart.js) |

## The RoE gate (security invariant)

Every target must be **authorized twice** before a single agent acts:

1. **Window** — `Authorization.Valid()`: owner set, scope non-empty, within the
   start/end window.
2. **Scope** — `engine.InScope(addr, Auth.Scope)`: the target address must
   resolve/equal an entry in the declared scope — URL/host, parent domain, CIDR
   or exact IP (and exact local file paths for binary targets).

Out-of-scope targets are refused by `Orchestrator.valid()` per-target. A valid
window is **never** enough on its own.

Severity is capped by `Auth.MaxSeverity`; L7 (`lateral`/`persistence`) refuse to
act unless `NoPersistence=false` **and** max severity allows critical — and even
then they only map vectors, never deploy.

## The Agent loop

```
for level in 1..MaxLevel:
    for plugin in registry.AtLevel(level):
        if plugin.Supported(target.Kind):
            runWithRetry(plugin, target)     # retries on transient (nil,err)
            → if res and res.Severity ≤ MaxSeverity: state.AddFinding(res)
    sleep(profile.nextDelay())                # pacing: default|fast|stealth
```

`runWithRetry` uses exponential backoff up to the profile's retry budget.
Concurrency across agents is capped by `Orchestrator.SetConcurrency`.

## Plugins

A plugin implements:

```go
type Plugin interface {
    Name() string
    MinLevel() int
    Supported(types.TargetKind) bool
    Run(ctx, *types.Target, func(types.Event)) (*Result, error)
}
```

Register it in `engine.BuiltinPlugins()` with its level; it is automatically
picked up by the ladder, `-list` and the README table. New *intel* modules
(`threatintel`, `templates`) merge their embedded set with the runtime-loaded
feeds from `LoadTemplateFile` / `LoadIOCFile` (see [INTEL.md](INTEL.md)).

## Persistence & reporting

- `internal/store` (SQLite, WAL) appends every finding/event; survives restarts.
- Dashboard reads live `State` for the current run and `store` for history.
- `internal/report` renders `report.md` (with a severity summary line) and
  `report.html`, plus `-export` JSON (with `stats`) / CSV.
