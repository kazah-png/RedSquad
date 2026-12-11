# Quickstart

Get a **real** engagement running against a lab target in about five minutes,
end-to-end: build, a local target, a campaign, the live dashboard, and reports.
Everything below is **authorized testing only** — target only systems you own.

## 1. Build

```bash
go mod download
go build -o redsquad .
./redsquad -version        # redsquad 0.8.x
```

## 2. Stand up a lab target

The easiest local lab is a couple of HTTP services on loopback — these are
**yours**, so they are trivially in scope:

```bash
# serve a directory listing on 8080 and 8081 (two 'web' targets)
python3 -m http.server 8080 &
python3 -m http.server 8081 &
```

## 3. Run the demo

**Zero-setup option** — redsquad spins up its own vulnerable lab on loopback,
scans it, and stops. No external target needed, fully authorized:

```bash
./redsquad --selfhost-lab --headless --maxlevel 6 --agents 3
# -> selfhost lab up; ~66 findings (chain, XSS, SQLi, dirb…); writes report.md
```

Or use your own local HTTP services:

```bash
./redsquad \
  --targets http://127.0.0.1:8080,http://127.0.0.1:8081 \
  --kinds web,web \
  --agents 6 --maxlevel 6 \
  --profile fast --headless \
  --export demo
```

You should see something like:

```
[+] deploying 6 agents (max level 6) on http://127.0.0.1:8080 [web]
[+] deploying 6 agents (max level 6) on http://127.0.0.1:8081 [web]
[+] done: N findings (2 targets) -> report.md / ... / demo.json
[+] done: returning (headless)
```

`report.md` opens with a severity summary; `demo.json` holds the findings plus
a `stats` block; `demo.csv` is the flat export.

## 4. Watch the dashboard (live)

Run without `--headless` so the dashboard stays up for review:

```bash
./redsquad --config campaign.json
# open http://127.0.0.1:8080   (Ctrl+C to stop)
```

The dashboard streams agents/grid/findings over SSE and renders four charts
(severity, per-target, escalation timeline, per-technique). `--bind 0.0.0.0
--auth user:pass` if you want to view it from another machine.

## 5. Reuse a campaign (recommended)

Put the RoE + targets in a file so every run is identical and auditable:

```bash
cat > campaign.json <<JSON
{
  "owner": "you",
  "scope": ["127.0.0.1:8080", "127.0.0.1:8081"],
  "maxseverity": "high",
  "no_persistence": true,
  "profile": "fast",
  "targets": [
    { "name": "web-a", "addr": "http://127.0.0.1:8080", "kind": "web", "agents": 6, "maxlevel": 6 }
  ]
}
JSON

./redsquad --config campaign.json --export out
```

See [DEPLOYMENT.md](DEPLOYMENT.md) for the full flag reference and the other
run modes (multi-target, headless/CI, network exposure with auth).

## 6. Control the engagement live (approval gate, kill switch, audit)

Turn on human-in-the-loop approvals so agents **pause** before intrusive
levels instead of proceeding automatically:

```bash
./redsquad --selfhost-lab --maxlevel 6 \
  --approvals --gatelevel 5 --export demo
# open http://127.0.0.1:8080 -> Governance panel
```

Every agent that reaches level ≥ `-gatelevel` emits an SSE `approval` event and
blocks until you **approve** or **deny** it from the dashboard's Governance
panel (or the API: `curl '/api/pending'`, `curl '/api/approve?key=TGT-LAB@5'`,
`curl '/api/deny?key=TGT-LAB@5'`). The **KILL SWITCH** button (or
`curl '/api/kill?reason=…'`) aborts every agent instantly. The append-only
audit trail (`who/what/decision/when`) is viewable in the panel, at
`/api/audit`, and exported as `<prefix>-audit.json` / `-audit.md` alongside your
normal `-export` output.

**Simulate first.** `-dryrun` walks the full ladder and all gates but never
contacts the target — ideal for validating config and governance risk-free:

```bash
./redsquad --config campaign.json -dryrun -approvals -export demo
```

## 7. Load fresh intel

```bash
go run ./tools/mkfeed -out cve.feed.json < cves.tsv
./redsquad --config campaign.json --cvefile cve.feed.json --iocfile ioc.feed.json
```

See [INTEL.md](INTEL.md).

## Keep it authorized

Every run is gated by RoE: a valid authorization **window** and the target
**inside the declared scope** — otherwise agents refuse outright (0 findings).
Read [EXPLOITATION.md](EXPLOITATION.md) to understand the capability ladder and
where L5–L7 are allowed to act.
