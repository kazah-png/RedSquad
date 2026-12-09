package report

// Machine-readable export of findings (JSON + CSV) for ingestion into other
// tooling (SIEMs, dashboards, spreadsheets, post-processing).

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"sort"
	"strconv"
	"time"

	"redsquad/internal/types"
)

// Stats summarizes a finding set for analytics.
type Stats struct {
	Findings   int             `json:"findings"`
	BySeverity map[string]int  `json:"bySeverity"`
	ByTarget   map[string]int  `json:"byTarget"`
	ByTech     map[string]int  `json:"byTech"`
	Timeline   []TimelinePoint `json:"timeline"`
}

// TimelinePoint is a one-minute bucket of findings.
type TimelinePoint struct {
	At    string `json:"at"` // RFC3339 minute bucket
	Count int    `json:"count"`
}

// computeStats builds the summary metrics for a finding set.
func computeStats(findings []types.Finding) Stats {
	st := Stats{Findings: len(findings), BySeverity: map[string]int{}, ByTarget: map[string]int{}, ByTech: map[string]int{}}
	buckets := map[string]int{}
	for _, f := range findings {
		st.BySeverity[string(f.Severity)]++
		t := f.Target
		if t == "" {
			t = "(unknown)"
		}
		st.ByTarget[t]++
		if f.Tech != "" {
			st.ByTech[f.Tech]++
		} else {
			st.ByTech["(none)"]++
		}
		if !f.At.IsZero() {
			bk := f.At.UTC().Truncate(time.Minute).Format(time.RFC3339)
			buckets[bk]++
		}
	}
	keys := make([]string, 0, len(buckets))
	for k := range buckets {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		st.Timeline = append(st.Timeline, TimelinePoint{At: k, Count: buckets[k]})
	}
	return st
}

// JSON renders findings as an indented JSON document with a stats summary.
func JSON(findings []types.Finding) []byte {
	doc := struct {
		Exported string          `json:"exported"`
		Stats    Stats           `json:"stats"`
		Findings []types.Finding `json:"findings"`
	}{Exported: time.Now().UTC().Format(time.RFC3339), Stats: computeStats(findings), Findings: findings}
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
