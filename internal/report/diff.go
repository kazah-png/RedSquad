package report

// Diff between two -export JSON files: what findings appeared, vanished, or
// changed severity between runs. Useful for scheduled/long-running campaigns.

import (
	"encoding/json"
	"os"

	"redsquad/internal/types"
)

// exportDoc mirrors the -export JSON document (the parts we need).
type exportDoc struct {
	Findings []types.Finding `json:"findings"`
}

// DiffResult summarizes changes between two finding sets.
type DiffResult struct {
	Added           []types.Finding   // present in next, missing in prev
	Removed         []types.Finding   // present in prev, missing in next
	SeverityChanged map[string]string // id -> "old->new"
}

// Diff compares prev vs next by finding id.
func Diff(prev, next []types.Finding) DiffResult {
	p := indexByID(prev)
	n := indexByID(next)
	res := DiffResult{SeverityChanged: map[string]string{}}
	for _, f := range next {
		if _, ok := p[f.ID]; !ok {
			res.Added = append(res.Added, f)
		} else if p[f.ID].Severity != f.Severity {
			res.SeverityChanged[f.ID] = string(p[f.ID].Severity) + "->" + string(f.Severity)
		}
	}
	for _, f := range prev {
		if _, ok := n[f.ID]; !ok {
			res.Removed = append(res.Removed, f)
		}
	}
	return res
}

// ReadExport loads findings from an -export JSON file.
func ReadExport(path string) ([]types.Finding, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var doc exportDoc
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil, err
	}
	return doc.Findings, nil
}

func indexByID(fs []types.Finding) map[string]types.Finding {
	m := map[string]types.Finding{}
	for _, f := range fs {
		m[f.ID] = f
	}
	return m
}
