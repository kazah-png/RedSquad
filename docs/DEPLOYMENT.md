# Deployment & operation

How to build, run, expose, schedule and release redsquad.

## Build

Go ≥ 1.26 (the CI pins it). Pure-Go deps — no cgo required.

```bash
go mod download
go vet ./...
go build -o redsquad .          # or: make build
CGO_ENABLED=0 go test ./...     # exactly what CI runs
```

Prebuilt binaries for linux/darwin/windows × amd64/arm64 are attached to every
[GitHub release](https://github.com/kazah-png/RedSquad/releases).

## Run

```bash
# single target
./redsquad --target https://honeypot.corp/app --kind web --agents 8 --maxlevel 5

# multi-target, one dashboard
./redsquad --targets https://a.corp/app,https://api.b.corp --kinds web,network

# from a reusable campaign file (RoE + targets + pacing)
./redsquad --config campaign.json

# headless (scripts/CI), with findings + feed
./redsquad --headless --config campaign.json \
    --cvefile cve.feed.json --iocfile ioc.feed.json --export out
```

`--headless` exits after the engagement; the default keeps the dashboard up
(Ctrl+C) so you can review the live charts. `--concurrency N` caps agents.

The dashboard listens on `127.0.0.1` by default. To expose it on a network,
**always** combine binding with auth:

```bash
./redsquad --bind 0.0.0.0 --auth user:strongpass --config campaign.json
```

Every route (including the SSE stream) is protected by HTTP Basic auth.

## Scheduling

For a recurring scan, pair `--headless` with a scheduler:

```bash
# 30-minute cadence, writing reports into a dated dir
0,30 * * * *  cd /opt/redsquad && ./redsquad --headless \
    --config /opt/redsquad/campaign.json -export /var/redsquad/out --port 0
```

`--headless` guarantees the process returns (no hang), so cron doesn't pile up
stale runs; `--bind 127.0.0.1` keeps the (unused) dashboards local.

## Keeping signatures current

See [INTEL.md](INTEL.md) — build CVE/IOC feeds with `tools/mkfeed` and load them
with `--cvefile` / `--iocfile`, so you refresh detections without rebuilding.

## Release (maintainer)

Releases are fully automated. Push a semver tag:

```bash
git tag vX.Y.Z
git push origin vX.Y.Z          # triggers .github/workflows/release.yml
```

`goreleaser` cross-compiles, computes `checksums.txt`, and creates a GitHub
release with archives for all platforms. `CHANGELOG.md` is kept manually per
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## Configuration reference

| Flag | Default | Purpose |
|------|---------|---------|
| `-target` / `-kind` | lab.local / web | single target address + kind |
| `-targets` / `-kinds` | — | multi-target (comma-separated, parallel) |
| `-config` | — | JSON campaign file (owns RoE + targets) |
| `-agents` / `-maxlevel` | 30 / 7 | squad size + ceiling |
| `-profile` | default | pacing: default|fast|stealth |
| `-concurrency` | 0 | max concurrent agents per target (0=∞) |
| `-db` | data/redsquad.db | SQLite history path |
| `-export` / `-outdir` | — / . | export prefix (with stats); output directory for report/export/engagement |
| `-cvefile` / `-iocfile` | — | load external CVE/IOC feeds |
| `-bind` / `-auth` | 127.0.0.1 / — | dashboard address / basic auth |
| `-diff` | — | compare two export JSONs (`prev,next`): added/removed/sev deltas |
| `-headless` | false | no dashboard; exit after engagement |
| `-port` | 8080 | dashboard HTTP port |
| `-owner` / `-maxsev` / `-no-persistence` | — | RoE when run without `-config` |
| `-list` / `-version` | — | arsenal inventory / version |
