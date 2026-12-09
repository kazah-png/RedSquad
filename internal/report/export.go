package report

// Machine-readable export of findings (JSON + CSV) for ingestion into other
// tooling (SIEMs, dashboards, spreadsheets, post-processing).

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"strconv"
	"time"

	"redsquad/internal/types"
)

// JSON renders findings as an indented JSON document.
func JSON(findings []types.Finding) []byte {
	doc := struct {
		Exported string          `json:"exported"`
		Findings []types.Finding `json:"findings"`
	}{Exported: time.Now().UTC().Format(time.RFC3339), Findings: findings}
	b, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return []byte(`{"error":"json encode failed"}`)
	}
	return b
}

// CSV renders findings as rows with a header. Evidence is flattened to " | ".
func CSV(findings []types.Finding) []byte {
	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	_ = w.Write([]string{"id", "agent", "target", "level", "severity", "tech", "title", "detail", "evidence", "at"})
	for _, f := range findings {
		_ = w.Write([]string{
			f.ID, f.AgentID, f.Target,
			strconv.Itoa(f.Level), string(f.Severity), f.Tech,
			f.Title, f.Detail, joinEv(f.Evidence),
			f.At.UTC().Format(time.RFC3339),
		})
	}
	w.Flush()
	return buf.Bytes()
}

func joinEv(ev []string) string {
	if len(ev) == 0 {
		return ""
	}
	out := ev[0]
	for _, e := range ev[1:] {
		out += " | " + e
	}
	return out
}
