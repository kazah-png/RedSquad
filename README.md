# redsquad — agentic red-team orchestration framework

[![CI](https://github.com/kazah-png/RedSquad/actions/workflows/build.yml/badge.svg)](https://github.com/kazah-png/RedSquad/actions/workflows/build.yml)

<p align="center"><img src="assets/logo.png" width="520" alt="redsquad"></p>

A modular, agent-based penetration-testing harness. It spawns a squad of
autonomous agents (default 30) that work a target in **escalating capability
levels** — from basic recon up to advanced exploitation/RE — while a **live
dashboard** streams every action and a **report generator** turns findings into
an escalation-ready document.

> ⚠️ **Authorized testing only.** This is a security framework. It enforces a
> **Rules-of-Engagement gate**: every target must carry a valid `Authorization`
> (owner, in-scope assets, expiry window, max severity). Targets that are not in
> scope or not authorized are **refused by every agent**. Run it only against
> systems you own or are explicitly contracted to test.

## Capability ladder
| Level | Style | Tools (plugins) |
|------|-------|-----------------|
| 1 | recon-basic | portscan, httprobe, dns |
| 2 | recon-advanced | dirb, subdomain, tech-detect, nmap |
| 3 | fingerprint | osint, banner-grab, cve-query |
| 4 | vuln-find | fuzz, sqli, xss, nuclei |
| 5 | exploit-basic | exploit-template, brute, deserial |
| 6 | exploit-advanced | rce, chain, privesc-mem |
| 7 | persistence-lateral | lateral, persistence, evasion |

> Level names/styles are capability labels for the ladder. No agent does
> anything its RoE forbids (persistence/lateral are capped by the target's
> authorization and off by default).

## Run it
```
go run . --demo
# open http://localhost:8080
```
Flags: `--agents 30 --maxlevel 7 --target <addr> --kind web|network|binary|service|cloud --port 8080 --timeout 90s --pacing <ms> --tool <exe> --toolargs a,b,c --db data/redsquad.db`.
`--db` sets the **SQLite history** path (default `data/redsquad.db`). Every
finding and event is persisted there; the dashboard's charts (severity by
risk, findings per target, escalation per minute) are served from
`/api/history` and survive restarts.

### Single target
```
./redsquad --target https://honeypot.corp/app --kind web --agents 8 --maxlevel 5
```

### Multi-target (mixed kinds, one dashboard)
```
./redsquad --targets https://a.corp/app,https://api.b.corp/v2 --kinds web,network --agents 10 --maxlevel 6
```
`--targets` and `--kinds` are comma-separated and parallel: element *i* of `--kinds`
gives the kind of element *i* of `--targets` (defaults to `web` when omitted).
`Orchestrator.RunMany` spins one state for all targets, assigns **globally unique
agent IDs** (A01..Axn), validates RoE per target, and returns a single merged
report (`report.md` / `report.html`) covering every objective.

On finish it writes `report.md`, a visual `report.html` (severity escalation bars)
and `data/engagement.json`; the live dashboard streams agents/grid/findings (SSE, no external deps).
`--pacing` adds a stealth delay + jitter between agent actions. Active tools
are configured via `--tool`/`--toolargs` (see `templates/README.md`).

## Architecture
```
main.go                 entrypoint (flags, target, dashboard, run, report)
internal/types          Target / Authorization (RoE) / Finding / Event / Level
internal/engine         Plugin registry + Agent loop + Orchestrator + State
internal/dashboard      HTTP + SSE streaming UI (+ /api/history)
internal/store          SQLite persistence (findings/events + aggregates)
internal/report         Markdown report generator
web/index.html          dashboard (vanilla JS, EventSource, Chart.js)
```

## Authorization (RoE) model
`types.Authorization` requires: owner, in-scope targets, expiry, and caps max
severity / persistence. `Orchestrator.Run` refuses any target without a valid
authorization. Persistence/lateral are disabled by default (`NoPersistence`).

## Plugins
`engine.Plugin` is the tool interface (`Name`, `MinLevel`, `Supported`, `Run`).
**Real arsenal (levels 1–5), working:**

| Plugin | Level | Kind | Does |
|--------|-------|------|------|
| `httprobe` | 1 | web | real HTTP(S) GET: status, Server banner, page title |
| `portscan` | 1 | network/web/service | real TCP sweep + banner grab |
| `hashes` | 1 | binary | file integrity hashes (md5/sha1/sha256, IOC) |
| `dnsrec` | 1 | network/web | DNS A/AAAA/MX/TXT/CNAME + subdomain probe |
| `tech-detect` | 2 | web | fingerprints Server / X-Powered-By / cookies |
| `cookiecheck` | 2 | web | cookie flags audit (Secure/HttpOnly/SameSite) |
| `dirb` | 2 | web | real path enumeration (wordlist, 2xx/3xx) |
| `secheaders` | 3 | web | security headers / cookie flags audit |
| `methodcheck` | 3 | web | HTTP method audit (TRACE/PUT/DELETE risk) |
| `corscheck` | 3 | web | CORS misconfig audit (ACAO reflection) |
| `revpe` | 3 | binary | static PE analysis: machine, sections, timestamp, PE32/(x64) |
| `ntdrv` | 3 | binary (.sys) | kernel/driver RE: PE + **ntoskrnl imports** (lab) |
| `strx` | 3 | binary | extract interesting strings (URLs/secrets/paths) |
| `elfre` | 3 | binary | cross-platform ELF header parse |
| `machore` | 3 | binary | cross-platform Mach-O header parse |
| `cvepath` | 4 | web | CVE-driven endpoint signatures (risky paths) |
| `exportpe` | 4 | binary | PE export table (DLL/driver functions) |
| `sections` | 4 | binary | PE section layout (name@va size) |
| `exetool` | 5 | any | invoke installed offensive tools (msfconsole/hydra/sqlmap/impacket) |
| `labauth` | 5 | network | non-destructive default-credential probe (lab) |

> L5 active exploitation is **RoE-gated** and for lab / authorized targets only.
> `exetool` runs a tool you have installed and configured; `labauth` probes
> default credentials non-destructively (single attempt, no lockouts). L6–7
> (rce + persistence/lateral) remain simulation placeholders behind the same
> `engine.Plugin` interface — adding a real one is only `r.Add(...)`.

## Roadmap
- Real plugins: HTTP fuzz, nuclei-style templates, SQLi/XSS checks, CVE-backed
  matching, exploit templates behind `engine.Plugin`. (**done:** web/network + PE/ELF/Mach-O + kernel driver RE)
- Per-agent concurrency tuning, retries, and stealth pacing.
- **Persistent findings DB + trend/escalation charts — done** (SQLite via
  `internal/store`, histogram/target/timeline charts on the dashboard).
- Multi-target, multi-kind engagements in one dashboard. (**done** `RunMany`)
- RE depth: PE imports/exports/strings, then cross-platform (ELF, Mach-O). (**done**)

## License
MIT.
