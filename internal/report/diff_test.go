package report

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"redsquad/internal/types"
)

func TestDiff(t *testing.T) {
	prev := []types.Finding{
		{ID: "A", Severity: types.SevHigh, Title: "old"},
		{ID: "B", Severity: types.SevInfo, Title: "gone"},
	}
	next := []types.Finding{
		{ID: "A", Severity: types.SevCritical, Title: "old"}, // sev changed
		{ID: "C", Severity: types.SevLow, Title: "new"},
	}
	d := Diff(prev, next)
	if len(d.Added) != 1 || d.Added[0].ID != "C" {
		t.Fatalf("added wrong: %+v", d.Added)
	}
	if len(d.Removed) != 1 || d.Removed[0].ID != "B" {
		t.Fatalf("removed wrong: %+v", d.Removed)
	}
	if sc, ok := d.SeverityChanged["A"]; !ok || sc != "high->critical" {
		t.Fatalf("severity change wrong: %v", d.SeverityChanged)
	}
}

func TestReadExport(t *testing.T) {
	fs := []types.Finding{{ID: "F1", Target: "t", Severity: types.SevHigh, At: time.Now().UTC()}}
	p := filepath.Join(t.TempDir(), "out.json")
	if err := os.WriteFile(p, JSON(fs), 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}
	got, err := ReadExport(p)
	if err != nil || len(got) != 1 || got[0].ID != "F1" {
		t.Fatalf("ReadExport: got=%v err=%v", got, err)
	}
}
