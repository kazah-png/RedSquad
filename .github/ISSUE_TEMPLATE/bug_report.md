---
name: Bug report
about: Report a defect in redsquad
title: '[bug] '
labels: bug
assignees: ''
---

## Describe the bug
A clear and concise description.

## To reproduce
```bash
# exact command / campaign file with REDACTED real target details
./redsquad -config campaign.json -profile fast -headless
```

## Expected behaviour
…

## Actual behaviour
Include the `report.md` summary line, crash/log tail, exit code.

## Environment
- OS / arch: (e.g. Windows 11 x64 / Ubuntu 22.04)
- Version: (`./redsquad -version`)
- Go (only if building): `go version`

## RoE
⚠️ Only file issues about **authorized** targets. If this happened against a
system you do not own or are not contracted to test, don't file it here.
