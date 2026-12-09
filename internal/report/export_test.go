package report

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"redsquad/internal/types"
)

func TestJSONExport(t *testing.T) {
	fs := []types.Finding{{ID: "F1", AgentID: "A01", Target: "lab",
		Level: 4, Title: "t", Severity: types.SevHigh, Tech: "x", At: time.Now().UTC()}}
	b := JSON(fs)
	var doc struct {
		Findings []types.Finding `json:"findings"`
		Stats    struct {
			Findings   int            `json:"findings"`
			BySeverity map[string]int `json:"bySeverity"`
		} `json:"stats"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if len(doc.Findings) != 1 || doc.Findings[0].ID != "F1" {
		t.Fatalf("unexpected JSON content: %s", string(b))
	}
	if doc.Stats.Findings != 1 || doc.Stats.BySeverity["high"] != 1 {
		t.Fatalf("expected stats.findings=1 high=1, got %+v", doc.Stats)
	}
}

func TestCSVExport(t *testing.T) {
	fs := []types.Finding{{ID: "F1", AgentID: "A01", Target: "lab", Level: 4,
		Severity: types.SevMedium, Tech: "x", Title: "multi,line", Detail: "d",
		Evidence: []string{"a", "b"}, At: time.Now().UTC()}}
	b := string(CSV(fs))
	lines := strings.Split(strings.TrimSpace(b), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected header+1 row, got %d lines", len(lines))
	}
	if !strings.HasPrefix(lines[0], "id,agent,target,level,severity,tech,title") {
		t.Fatalf("bad header: %q", lines[0])
	}
	if !strings.Contains(lines[1], "F1") || !strings.Contains(lines[1], "a | b") {
		t.Fatalf("bad row: %q", lines[1])
	}
}
