# Contributing to redsquad

Thanks for wanting to help — and for reading this first. redsquad is an
offensive security framework, so there are a few ground rules before you touch
the bench.

Everyone in this project is expected to follow our [Code of Conduct](CODE_OF_CONDUCT.md).

## Before you start

- **Authorized testing only.** The whole framework is built around the
  Rules-of-Engagement gate (`types.Authorization`). New features must keep that
  gate enforced: every target without a valid authorization must be refused.
  Do not land changes that weaken or bypass the RoE check.
- **Scope discipline.** This project deliberately does **not** ship general
  anti-cheat bypasses or consumer rootkits/Evasion-Drivers. Kernel RE lives in
  the `ntdrv` **lab plugin** for your own modules only. Keep new plugins within
  that line unless the maintainer explicitly widens it.

## Setup

```bash
go mod download      # pure-Go deps, no cgo
go vet ./...
go build -o redsquad .
CGO_ENABLED=0 go test ./...   # CI runs this exact command
```

Windows note: the CI uses `CGO_ENABLED=0` on all three OSes (a macOS dyld quirk
with cgo; PowerShell ignores `VAR=cmd`, so set the env via the workflow's
`env:` field, not shell syntax).

## How to contribute

1. Open an issue describing the change (bug, new plugin, RE module, doc).
2. Fork, branch, and write code **in English** (identifiers, comments, docs).
3. For new plugins, follow the `engine.Plugin` interface and register the
   plugin in `BuiltinPlugins()`:
   - `name` is a unique lowercase slug;
   - `MinLevel` matches the capability ladder in `internal/types.DefaultLevels`;
   - `Supported(kinds)` controls which target kinds it runs against;
   - findings respect the target's `Authorization.MaxSeverity`.
4. Add a test (real servers via `httptest`/`net.Listener` are preferred over
   mocks — the arsenal proves itself against live wire).
5. Run the full suite above locally — it must be green.
6. Commit with a clear message and open a Pull Request.

## Reporting security issues

Do **not** open a public issue for sensitive vulnerabilities. See
[`SECURITY.md`](SECURITY.md) for the private reporting path.

## Code style

- `gofmt` clean.
- Pure functions at the edges; errors returned, not swallowed.
- Comments say *why*, not *what*.
- Bounded everything: size gates on buffers and loops, fail closed.

Everything else is normal open-source kindness: be constructive, credit
previous work, and don't be a dick.
