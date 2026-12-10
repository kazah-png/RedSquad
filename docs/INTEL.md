# Threat-intel: feeds, CVEs & indicators

redsquad ships a curated CVE signature set and an IOC engine, and can pull in
**external feeds** at runtime so detections stay current without a rebuild.

## Embedded set

- **`templates`** (L4 web): ~57 curated CVE signatures, 2017–2026 — Dec-2026
  Patch Tuesday (Exchange `CVE-2026-145693`, Shibboleth `CVE-2026-145755`),
  PAN-OS, Fortinet, GitLab, Next.js, Citrix, Confluence, MOVEit, TeamCity,
  Cisco, Joomla, Log4j, etc. Each is `{id, path, keywords[], severity}` and is
  matched when a request to `path` returns body containing any keyword.
- **`threatintel`** (L1): flags targets that equal/resolve to a known attacker
  IP (embedded IOCs from public Dec-2026 reporting, e.g. NHN Cloud/NVIDIA C2s).

> Scope note: signatures only cover **HTTP-detectable** surfaces. Desktop /
> identity / kernel flaws (TeamViewer RCE, Entra Connect, Narrator, APIM) have
> no web path — they are patch + mitigation, not path signatures.
> The embedded set is **curated**, not the whole NVD.

## External feeds

```bash
# load an extra CVE set
./redsquad --cvefile cve.feed.json --config campaign.json

# load extra indicators
./redsquad --iocfile ioc.feed.json --config campaign.json
```

Feed JSON shape:

```json
{ "cves": [
    { "id": "CVE-9999-0001", "path": "/api/login",
      "keywords": ["product", "fragile"], "severity": "critical" }
] }
```

```json
{ "iocs": [
    { "ip": "203.0.113.66", "note": "c2 node" }
] }
```

Loads are **validated and deduplicated** against the embedded + already-loaded
set; malformed or duplicate entries are skipped (counted).

## Building your own feed: `tools/mkfeed`

```bash
# cves.tsv (id<TAB>path<TAB>keyword[,keyword…]<TAB>severity)
CVE-9999-0101\t/api/login\tproductx,vuln\tcritical
CVE-9999-0102\t/health\tproductx\tmedium

# iocs.tsv (ip<TAB>note)
203.0.113.66\tc2 node

go run ./tools/mkfeed -out cve.feed.json < cves.tsv
go run ./tools/mkfeed -kind ioc -out ioc.feed.json < iocs.tsv
```

`#` comments and blank lines are ignored. Duplicate ids/ips in the TSV are
skipped. The generated files match the schema above exactly and are ready for
`--cvefile` / `--iocfile`.

## Keeping "everything up to date"

There is no binary that can hold "all CVEs" — the honest, practical path is a
feed you refresh:

1. Pull the CVEs you care about into a TSV (from NVD/EPSS/feeds or your own
   research), keeping only `path`-detectable ones.
2. `tools/mkfeed -out cve.feed.json < latest.tsv`.
3. Point `--cvefile` at it. Update the file on a cadence (see
   [DEPLOYMENT.md](DEPLOYMENT.md)).

The `iocList` and `cveTemplates` embedded sets can also be extended in source
and released — feeds let you move faster than release cadence.
