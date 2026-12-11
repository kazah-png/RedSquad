# redsquad — agentic red-team orchestration framework

[![CI](https://github.com/kazah-png/RedSquad/actions/workflows/build.yml/badge.svg)](https://github.com/kazah-png/RedSquad/actions/workflows/build.yml)
[![Release](https://img.shields.io/github/v/release/kazah-png/RedSquad?sort=semver)](https://github.com/kazah-png/RedSquad/releases)
[![Downloads](https://img.shields.io/github/downloads/kazah-png/RedSquad/total)](https://github.com/kazah-png/RedSquad/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

<p align="center"><img src="assets/logo.png" width="520" alt="redsquad"></p>

---

**Maintainer & architect: [Kazah (kazah-png)](https://github.com/kazah-png)**.
New here? Read [CONTRIBUTING](CONTRIBUTING.md) and the
[Code of Conduct](CODE_OF_CONDUCT.md) before opening a PR, and see
[SECURITY](SECURITY.md) for the private vulnerability-reporting path.

**Docs:** [QUICKSTART](docs/QUICKSTART.md) · [ARCHITECTURE](docs/ARCHITECTURE.md) · [EXPLOITATION](docs/EXPLOITATION.md) · [DEPLOYMENT](docs/DEPLOYMENT.md) · [INTEL](docs/INTEL.md)

---

> 🟢 **Status: Feature-complete / Maintenance mode.** redsquad reached its
> `v1.0.0` feature set. It is in maintenance: bug/security fixes and dependency
> updates only, no new plugins or feature work. See [CHANGELOG](CHANGELOG.md).

---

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
Flags: `--agents 30 --maxlevel 7 --target <addr> --kind web|network|binary|service|cloud --port 8080 --timeout 90s --pacing <ms> --tool <exe> --toolargs a,b,c --db data/redsquad.db --headless`.
`--headless` skips the dashboard and exits after the engagement — use it in
scripts/CI (the default blocks until Ctrl+C so you can review the live charts).
The dashboard listens on `127.0.0.1` by default; use `--bind 0.0.0.0 --auth user:pass`
to serve it on the network with Basic auth protecting every route. `--concurrency N`
caps how many agents hit a target simultaneously (0 = unlimited) to keep scans
polite on shared/lab targets. `--cvefile feed.json` and `--iocfile feed.json`
load extra CVE signatures / IOC indicators at runtime (see
`examples/cve.feed.example.json`, `examples/ioc.feed.example.json`) — the way to
consume up-to-date NVD/EPSS or custom feeds without rebuilding. Build feeds from
simple TSV with `go run ./tools/mkfeed -out feed.json < cves.tsv`
(`id<TAB>path<TAB>kw,kw<TAB>severity`) or `-kind ioc` for indicators.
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
Use `-export <prefix>` to also write a consolidated `<prefix>.json` + `<prefix>.csv`
of all findings from the SQLite history for ingestion into other tooling. The
Markdown report includes a severity **summary** line first, the dashboard has
severity + search **filters** on the Findings panel, and `-version` prints the
build (`1.0.0`).
`--pacing` adds a stealth delay + jitter between agent actions. Active tools
are configured via `--tool`/`--toolargs`.

### Reusable campaigns (`-config`)
Define the whole engagement — RoE window + target list — in one JSON file and
reuse it instead of typing flags:
```json
{
  "owner": "sam",
  "scope": ["https://lab.corp/app", "10.0.0.0/24"],
  "maxseverity": "critical",
  "no_persistence": false,
  "timeout": "45s",
  "profile": "stealth",
  "pacing": "200ms",
  "targets": [
    { "addr": "https://lab.corp/app", "kind": "web", "agents": 8, "maxlevel": 7 },
    { "addr": "10.0.0.5", "kind": "network", "agents": 4, "maxlevel": 6, "tool": "hydra", "toolargs": ["-L", "u.txt"] }
  ]
}
```
Run it with `./redsquad -config campaign.json`. The campaign RoE unlocks real
behaviour: `maxseverity: critical` lets `sqli`/`rce` surface critical findings,
and `no_persistence: false` lets the L7 `lateral`/`persistence` modules run
(vector mapping only). See [`examples/campaign.example.json`](examples/campaign.example.json).
Without `-config`, single/multi-target runs use `-owner`, `-maxsev`,
`-no-persistence` and `-profile` (`default|fast|stealth`) flags.
Stealth pacing adds a large jitter ceiling and plugin retries with backoff;
`fast` drops retries and most delay for quick, noisy scans.

## Architecture
```
main.go                 entrypoint (flags, config, dashboard, run, report)
config.go               JSON campaign loader (RoE + target list)
internal/types          Target / Authorization (RoE) / Finding / Event / Level
internal/engine         Plugin registry + Agent loop + Orchestrator + State
internal/dashboard      HTTP + SSE streaming UI (+ /api/history)
internal/store          SQLite persistence (findings/events + aggregates)
internal/report         Markdown report generator
web/index.html          dashboard (vanilla JS, EventSource, Chart.js)
```

## Authorization (RoE) model
`types.Authorization` requires: owner, in-scope targets, expiry, and caps max
severity / persistence. `Orchestrator.Run`/`RunMany` refuses any target that is
**not proven to sit inside the declared `Scope`** (URL/host, parent-domain,
CIDR or exact IP) — a valid window alone is never enough. This scope test
happens per target before a single agent acts. Persistence/lateral are disabled
by default (`NoPersistence`).

## Plugins
`engine.Plugin` is the tool interface (`Name`, `MinLevel`, `Supported`, `Run`).
**Real arsenal (levels 1–7), working:**

| Plugin | Level | Kind | Does |
|--------|-------|------|------|
| `httprobe` | 1 | web | real HTTP(S) GET: status, Server banner, page title |
| `selfcheck` | 1 | any | RoE smoke test (owner/scope/maxsev/persistence posture) |
| `threatintel` | 1 | network/service | IOC check vs embedded indicator set (attacker C2s) |
| `portscan` | 1 | network/web/service | real TCP sweep + banner grab |
| `hashes` | 1 | binary | file integrity hashes (md5/sha1/sha256, IOC) |
| `dnsrec` | 1 | network/web | DNS A/AAAA/MX/TXT/CNAME + subdomain probe |
| `tech-detect` | 2 | web | fingerprints Server / X-Powered-By / cookies |
| `webtech` | 2 | web | framework/stack fingerprint (PHP, WordPress, Django, Next.js…) |
| `cookiecheck` | 2 | web | cookie flags audit (Secure/HttpOnly/SameSite) |
| `dirb` | 2 | web | real path enumeration (wordlist, 2xx/3xx) |
| `webforms` | 2 | web | login/form surface discovery (actions + input fields) |
| `secheaders` | 3 | web | security headers / cookie flags audit |
| `methodcheck` | 3 | web | HTTP method audit (TRACE/PUT/DELETE risk) |
| `corscheck` | 3 | web | CORS misconfig audit (ACAO reflection) |
| `banners` | 3 | network/service | real banner grab + service fingerprint (SSH/FTP/SMTP/Redis/MySQL…) |
| `tlsinfo` | 3 | network/service | TLS handshake: version + cert capture (expired/self-signed flags) |
| `sshhand` | 3 | network/service | SSH handshake: banner + KEX/host-key algorithms |
| `smtpchk` | 3 | network/service | SMTP greeting + EHLO caps + STARTTLS presence |
| `webmeta` | 3 | web | robots.txt / security.txt / sitemap / crossdomain scrape |
| `protoscan` | 3 | network/service | identify unknown services (SSH/FTP/SMTP/Redis/HTTP/MySQL…) |
| `revpe` | 3 | binary | static PE analysis: machine, sections, timestamp, PE32/(x64) |
| `ntdrv` | 3 | binary (.sys) | kernel/driver RE: PE + **ntoskrnl imports** (lab) |
| `strx` | 3 | binary | extract interesting strings (URLs/secrets/paths) |
| `elfre` | 3 | binary | cross-platform ELF header parse |
| `machore` | 3 | binary | cross-platform Mach-O header parse |
| `rdns` | 3 | network/service | reverse DNS (PTR) + forward-confirmation |
| `cvepath` | 4 | web | CVE-driven endpoint signatures (risky paths) |
| `fuzz` | 4 | web | real HTTP path/method fuzzer (embedded wordlist, status flags) |
| `templates` | 4 | web | mini nuclei-style CVE signature matching (path + keyword) |
| `binmeta` | 4 | binary | entropy (whole + per-section), packer fingerprint, overlay detect |
| `exportpe` | 4 | binary | PE export table (DLL/driver functions) |
| `peimports` | 4 | binary | PE import table (DLL + imported functions) |
| `sections` | 4 | binary | PE section layout (name@va size) |
| `exetool` | 5 | any | invoke installed offensive tools (msfconsole/hydra/sqlmap/impacket) |
| `labauth` | 5 | network | non-destructive default-credential probe (lab) |
| `sqli` | 6 | web | real error-based + boolean-blind SQL injection detection |
| `xss` | 6 | web | real reflected cross-site-scripting detection (marker echo) |
| `rce` | 6 | web | real OS command-injection detection (marker + time-based) |
| `chain` | 6 | web | correlate signals into a synthetic escalation path |
| `lateral` | 7 | web/network/service | RoE-gated lateral-surface mapping (authorized only) |
| `persistence` | 7 | web/network/binary/service | RoE-gated persistence-vector inventory (authorized only) |

### RoE note
L5+ active exploitation is **RoE-gated**: it only ever runs on in-scope,
authorized targets. `sqli`/`rce` emit `critical` findings that are **dropped by
the RoE `MaxSeverity` cap** unless the target's authorization allows critical
impact. `lateral`/`persistence` (L7) **refuse to execute entirely** unless the
authorizer sets `NoPersistence=false` **and** allows critical severity; by
default (`NoPersistence=true`) they return a clear RoE refusal instead of
acting. They never deploy persistence — on a fully authorized lab they map the
real vectors only.

## Roadmap
- Real plugins — **done**: everything from recon to L7 exploitation;
  HTTP fuzz + nuclei-style CVE templates (L4), plus protocol-aware banner/TLS
  grab (L3) all shipped.
- **Pacing profiles + retry backoff — done** (`-profile` default|fast|stealth,
  per-campaign `profile`/`pacing`).
- **Deep binary RE — done** (binmeta entropy/packer/overlay + full PE/ELF
  Mach-O parsing).
- **Reusable campaign config (`-config`) — done** (RoE + target list JSON).
- **Persistent findings DB + trend/escalation charts — done** (SQLite via
  `internal/store`, histogram/target/timeline charts on the dashboard).
- Multi-target, multi-kind engagements in one dashboard. (**done** `RunMany`)
- RE depth: PE imports/exports/strings, then cross-platform (ELF, Mach-O). (**done**)

## Author & credits
- **Creator & maintainer:** [Kazah (kazah-png)](https://github.com/kazah-png) — concept, architecture and the whole arsenal.

This project is not affiliated with, endorsed by, or connected to any vendor or
product whose tooling it may invoke. It is a self-hosted research framework
intended for authorized testing only.

## License
Distributed under the [MIT License](LICENSE).
