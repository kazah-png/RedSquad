package engine

// External feed intake: load CVE signatures and IOC entries from JSON files so
// the engine consumes up-to-date lists (NVD/EPSS dumps, custom feeds) without a
// rebuild. Entries are validated and deduplicated against the embedded set.

import (
	"encoding/json"
	"os"

	"redsquad/internal/types"
)

// extTpl is a CVE signature as written on disk.
type extTpl struct {
	ID       string   `json:"id"`
	Path     string   `json:"path"`
	Keywords []string `json:"keywords"`
	Severity string   `json:"severity"`
}

// templateFile is the on-disk shape for -cvefile.
type templateFile struct {
	CVEs []extTpl `json:"cves"`
}

// extIOC is an indicator as written on disk.
type extIOC struct {
	IP   string `json:"ip"`
	Note string `json:"note"`
}

// iocFile is the on-disk shape for -iocfile.
type iocFile struct {
	IOCs []extIOC `json:"iocs"`
}

// LoadTemplateFile appends CVE signatures, rejecting duplicates/bad entries.
// Returns the number of signatures successfully added.
func LoadTemplateFile(path string) (int, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	var f templateFile
	if err := json.Unmarshal(b, &f); err != nil {
		return 0, err
	}
	seen := map[string]bool{}
	for _, t := range append(append([]tpl{}, cveTemplates...), extraTemplates...) {
		seen[t.id] = true
	}
	n := 0
	for _, e := range f.CVEs {
		if e.ID == "" || e.Path == "" || seen[e.ID] {
			continue
		}
		seen[e.ID] = true
		sev := types.SevHigh
		if s := severityFromString(e.Severity); s != "" {
			sev = s
		}
		extraTemplates = append(extraTemplates, tpl{id: e.ID, path: e.Path, kw: e.Keywords, sev: sev})
		n++
	}
	return n, nil
}

// LoadIOCFile appends indicators, rejecting duplicates. Returns added count.
func LoadIOCFile(path string) (int, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	var f iocFile
	if err := json.Unmarshal(b, &f); err != nil {
		return 0, err
	}
	seen := map[string]bool{}
	for _, t := range append(append([]iocEntry{}, iocList...), extraIOCs...) {
		seen[t.ip] = true
	}
	n := 0
	for _, e := range f.IOCs {
		if e.IP == "" || seen[e.IP] {
			continue
		}
		seen[e.IP] = true
		addIOC(e.IP, e.Note)
		n++
	}
	return n, nil
}

// severityFromString maps a severity string to types.Severity ("" if unknown).
func severityFromString(s string) types.Severity {
	switch s {
	case "critical":
		return types.SevCritical
	case "high":
		return types.SevHigh
	case "medium":
		return types.SevMedium
	case "low":
		return types.SevLow
	case "info":
		return types.SevInfo
	}
	return ""
}
