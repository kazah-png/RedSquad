# Security Policy

redsquad is an **offensive security research framework**. Because of what it
does, we take the safe-handling of reported issues seriously.

## Supported versions

Only the latest release on `master` is supported. We recommend building from a
tagged release for reproducibility.

## Reporting a vulnerability

- **Sensitive / exploitable issues:** do **not** open a public GitHub issue or
  PR. Report privately to the maintainer by opening a **private advisory**
  (GitHub → *Security → Report a vulnerability*), or email the repository
  owner (via the GitHub profile). Include:
  - affected release/commit and build flags;
  - a minimal reproduction (code, `httptest`/lab setup, crash log);
  - impact and a suggested fix if you have one.
- **Non-sensitive bugs / hardening suggestions:** open a normal issue with a
  clear title.
- **Documentation or misuse:** open a normal issue or discussion.

## Scope

This project has no secrets to leak; it is a self-hosted framework you run
against your **own** infrastructure. The most important "security" concern is
therefore **operational**: redsquad can act aggressively on targets. Please do
not run it against any system you do not own or are not contracted to test.

## Handling

- We aim to acknowledge reports within **5 business days**.
- We classify via CVSS v3.1 and will coordinate a fix, a workaround, or an
  advisory as appropriate.
- The RoE gate is the single most critical invariant; regression reports
  against the authorization model are treated as highest priority.

## Thanks

Reporting issues responsibly helps everyone — especially that this tool only
ever fires on targets whose keys Sam actually has permission to touch.
