# Changelog

All notable changes to **redsquad** are documented here.
Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Releases:
[`semver`](https://semver.org/).

## [1.0.0] - 2026-12-11

> **Status: Feature-complete / Maintenance mode.** From this release redsquad
> is a finished feature set; only bug/security fixes and dependency updates.

### Added
- **Stop engagement** (`POST /api/stop` + dashboard button, SSE `stop` event):
  ends the active run context via `engine.Control.Stop` without dropping the
  HTTP server or the SQLite-backed charts (distinct from the kill switch).
- **`--dry-run` preflight**: validates campaign/flags, per-target RoE (window +
  scope gate) and configured `--tool` binaries (`exec.LookPath`), prints a
  summary and exits `0` (or `1` on RoE failure) with no agents and no network.
- **`dependabot.yml`**: weekly `gomod` + `github-actions` update checks.
- **Self-contained binary**: dashboard (`web/index.html`) compiled into the
  build via `//go:embed`; `.goreleaser` output is portable from any directory.

### Changed
- Version bumped `0.8.4` → `1.0.0` (`main.Version`, ldflags-injectable).
- README opens with a **Feature-complete / Maintenance mode** status note.

[1.0.0]: https://github.com/kazah-png/RedSquad/releases/tag/v1.0.0

## [0.8.4] - 2026-12-11

### Added
- **Releases now include `mkfeed`**: goreleaser builds the feed generator next
  to `redsquad`, so you can build feeds straight from a release binary.
- **`-list` summary**: footer prints per-level counts (e.g. `L1×6 … = 41
  plugins`).
- **RoE action middleware** (`engine.CheckAction`/`CheckTarget`): every
  destination is scope/window-validated before a tool acts; refusals are
  audited.
- **Approval Gate** (human-in-the-loop): `-approvals` / `-gatelevel` pause
  agents at intrusive levels until approved or denied; SSE `approval` events,
  `/api/pending|approve|deny`.
- **Kill Switch**: `Control.Kill(reason)` cancels the root context shared by
  every agent/subprocess; `/api/kill` + dashboard button.
- **SQLite audit trail**: append-only `audit` table; `/api/audit`; exported to
  Markdown/JSON (`<prefix>-audit.md` / `-audit.json`).
- **Dry-run**: `-dryrun` simulates the full ladder + gates with zero target
  contact.
- **Embedded UI**: dashboard (`web/index.html`) compiled into the binary via
  `//go:embed`; Governance panel lists pending approvals with approve/deny,
  kill switch, and an audit viewer.

[0.8.4]: https://github.com/kazah-png/RedSquad/compare/v0.8.3...v0.8.4

## [0.8.3] - 2026-12-11

### Docs
- **QUICKSTART**: 5-minute authorized-lab run (build, local targets, campaign,
  dashboard, export).
- **EXPLOITATION**: capability ladder L1–7, the RoE gate invariant, and how
  L5–L7 are allowed to act.

[0.8.3]: https://github.com/kazah-png/RedSquad/compare/v0.8.2...v0.8.3

## [0.8.2] - 2026-12-10

### Docs
- New `docs/` set: **ARCHITECTURE** (packages, RoE gate, agent loop, plugins),
  **DEPLOYMENT** (build/run/expose/schedule/release + flag reference),
  **INTEL** (feeds, mkfeed, keeping signatures current). Linked from the README.

[0.8.2]: https://github.com/kazah-png/RedSquad/compare/v0.8.1...v0.8.2

## [0.8.1] - 2026-12-10

### Added
- **Feed validation + dedup**: `-cvefile` / `-iocfile` loads now reject
  duplicates (vs embedded + already-loaded) and malformed entries.
- **`tools/mkfeed`**: build feed JSON from simple TSV (CVE or IOC) — the easy
  path to keeping the signatures current.

### Tests
- feed dedup (second load of same ids adds 0).

[0.8.1]: https://github.com/kazah-png/RedSquad/compare/v0.8.0...v0.8.1

## [0.8.0] - 2026-12-09

### Added
- **External CVE/IOC feeds**: `--cvefile` and `--iocfile` load extra CVE
  signatures and IOC indicators at runtime from JSON, so the engine consumes
  up-to-date lists (NVD/EPSS dumps, custom feeds) without a rebuild.
- Example feeds under `examples/cve.feed.example.json` / `ioc.feed.example.json`.

### Tests
- feed loaders round-trip (+2 templates, +2 IOCs).

[0.8.0]: https://github.com/kazah-png/RedSquad/compare/v0.7.9...v0.8.0

## [0.7.9] - 2026-12-09

### Added
- **`templates` CVE set expanded to ~57 signatures** (curated critical
  web-detectable CVEs 2017–2026): Dec-2026 Patch Tuesday items
  (CVE-2026-145693 Exchange, CVE-2026-145755 Shibboleth) plus PAN-OS
  (3400/21887/0012), Fortinet (21762/55591/47575), GitLab 2025 (25293/2825/
  31161), Next.js (29927), Citrix (4966/3519), Confluence (22527), MOVEit
  (34362), TeamCity (27198/42793), Cisco (20198), Joomla (23752) and more.

### Notes
- This is a curated detection set, not the whole NVD (not enumerable in
  binary). Signatures only cover web/HTTP-detectable CVE surfaces — desktop/
  identity/kernel flaws (TeamViewer RCE, Entra, Narrator) are patch/mitigation,
  not path signatures.

[0.7.9]: https://github.com/kazah-png/RedSquad/compare/v0.7.8...v0.7.9

## [0.7.8] - 2026-12-09

### Added
- **`threatintel`** (L1, network/service): flags targets that resolve to / equal
  a known attacker indicator IP (embedded IOC set sourced from public Oct-Dec
  2026 breach reporting, e.g. NHN Cloud/NVIDIA C2s).
- `templates`: added web-surface signatures for Apereo CAS SpEL RCE
  (CVE-2022-39166), the Dec-2026 SharePoint 9.8 RCE path and Exchange OWA.

### Tests
- threatintel IOC hit + clean-IP case (offline, no DNS).

[0.7.8]: https://github.com/kazah-png/RedSquad/compare/v0.7.7...v0.7.8

## [0.7.7] - 2026-12-09

### Added
- **Agent concurrency cap**: `--concurrency N` limits how many agents hit a
  target simultaneously (0 = unlimited). Verified: 20 agents at cap 2 complete
  cleanly, no deadlock.
- `templates`: CVE signatures expanded to ~40 (CVE-2021-42013, 2022-30190,
  2021-3129, 2023-46604, 2022-40684, 2023-27350…).

[0.7.7]: https://github.com/kazah-png/RedSquad/compare/v0.7.6...v0.7.7

## [0.7.6] - 2026-12-09

### Added
- **Per-technique analytics**: `store.FindingsByTech` + `/api/history` now include
  `byTech`; the dashboard gains a horizontal bar chart of the top techniques
  (which plugin produced what).

[0.7.6]: https://github.com/kazah-png/RedSquad/compare/v0.7.5...v0.7.6

## [0.7.5] - 2026-12-09

### Added
- **`protoscan`** (L3, network/service): identifies unknown services on any TCP
  port by sending a battery of protocol greetings/probes (SSH, FTP, SMTP,
  MySQL/Postgres, Redis, HTTP, ident).
- `templates`: CVE signature set extended (CVE-2022-1388, 41040, 26084,
  22947, 44228 variants…).

### Tests
- protoscan over a live listener (Redis `PING`→`+PONG`).

[0.7.5]: https://github.com/kazah-png/RedSquad/compare/v0.7.4...v0.7.5

## [0.7.4] - 2026-12-09

### Security
- **Dashboard hardening**: now binds `127.0.0.1` by default (was all
  interfaces). Added `--bind` to pick the address and `--auth user:pass` to
  protect every route (including SSE) with HTTP Basic auth (constant-time
  compare). Verified: no/wrong creds → `401`, correct → `200`.

[0.7.4]: https://github.com/kazah-png/RedSquad/compare/v0.7.3...v0.7.4

## [0.7.3] - 2026-12-09

### Added
- **`peimports`** (L4, binary): standalone PE import-table dump (DLLs + imported
  functions), independent of `ntdrv`.
- **`webforms`** (L2, web): discovers login/form surface (action URLs + input
  fields, password forms).

### Tests
- webforms login surface over `httptest` (login + search forms).

[0.7.3]: https://github.com/kazah-png/RedSquad/compare/v0.7.2...v0.7.3

## [0.7.2] - 2026-12-09

### Added
- **`webtech`** (L2, web): framework/stack fingerprint from headers, cookies and
  body markers (PHP, ASP.NET, nginx, WordPress, Django, Next.js, Spring Boot…).
- **`rdns`** (L3, network/service): reverse DNS (PTR) with forward-confirmation.

### Tests
- webtech detection over `httptest` (PHP + WordPress) and no-match cases.

[0.7.2]: https://github.com/kazah-png/RedSquad/compare/v0.7.1...v0.7.2

## [0.7.1] - 2026-12-09

### Added
- **Campaign metrics in the JSON export**: a `stats` block with `findings`,
  `bySeverity`, `byTarget`, `byTech` and a per-minute `timeline` — the export
  is now self-contained analytics.
- **`GET /api/findings`** dashboard endpoint: returns the full stored finding
  set from SQLite (raw history for integration/review).

[0.7.1]: https://github.com/kazah-png/RedSquad/compare/v0.7.0...v0.7.1

## [0.7.0] - 2026-12-09

### Added
- **`-headless` flag**: run without the dashboard and **exit after the
  engagement** — makes redsquad usable in scripts and CI (previously it blocked
  forever waiting on the dashboard keep-alive).
- **GitHub project polish**: release/downloads badges, issue templates
  (bug / feature) + issue config pointing to the security policy.

### Changed
- `-version` reports `0.7.0`.

[0.7.0]: https://github.com/kazah-png/RedSquad/compare/v0.6.0...v0.7.0

## [0.6.0] - 2026-12-09

### Added
- **Automated releases**: `.goreleaser.yml` + `release` workflow produce
  cross-platform binaries on every `v*` tag (linux/darwin/windows, amd64/arm64).
- **Scope hardening for file targets**: `InScope` now matches exact local paths
  (`C:/lab/...`) so binary RE targets are authorized correctly.

### Changed
- `Version` is now a `var` (injectable via `ldflags -X main.Version=...`).

## [0.5.0] - 2026-12-09

### Security
- **RoE scope enforcement** (`engine/scope.go`): `Orchestrator` now refuses any
  target that is not proven inside the declared `Auth.Scope` (URL/host,
  parent-domain, CIDR, exact IP) **before a single agent acts**. A valid
  authorization window alone is no longer enough. Live-checked: out-of-scope
  targets yield 0 findings.

## [0.4.0] - 2026-12-09

### Added
- **Protocol-aware modules** (L3): `sshhand` (SSH handshake + KEX/host-key),
  `smtpchk` (greeting + EHLO + STARTTLS), `webmeta` (robots/security.txt/etc).
- **Analytical plugins**: `selfcheck` (RoE smoke test), `chain` (correlates
  signals into an escalation path).
- **`binmeta`** (L4): Shannon entropy (whole file + per PE section), packer
  fingerprint (UPX/ASPack/VMProtect/Themida…), overlay detection.
- **`templates`**: CVE signature set expanded to ~20 entries.
- **Findings export**: `-export <prefix>` writes consolidated JSON + CSV from
  the SQLite history.
- **Campaign names**: per-target `name` in `-config` (used in logs).
- **Report summary** line; **dashboard filters** (severity + search);
  `-version` flag.

### Other
- Expanded CVE templates; pacing profiles (`-profile`) + retry backoff;
  reusable campaign config (`-config`); LICENSE/CONTRIBUTING/SECURITY/CODE_OF_CONDUCT.

[0.6.0]: https://github.com/kazah-png/RedSquad/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/kazah-png/RedSquad/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/kazah-png/RedSquad/tree/v0.4.0
