package store

import (
	"path/filepath"
	"testing"
	"time"

	"redsquad/internal/types"
)

// mkstore opens an isolated DB in the temp dir (pure-Go driver, no cgo).
func mkstore(t *testing.T) *Store {
	t.Helper()
	s, err := Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func TestOpenAndMigrate(t *testing.T) {
	s := mkstore(t)
	if s == nil {
		t.Fatal("nil store")
	}
}

func TestAddFindingAndAggregates(t *testing.T) {
	s := mkstore(t)
	now := time.Now().UTC()
	for i, sev := range []types.Severity{types.SevHigh, types.SevHigh, types.SevLow, types.SevCritical} {
		if err := s.AddFinding(&types.Finding{
			ID: "F" + string(rune('A'+i)), AgentID: "A01", Target: "lab.local",
			Level: 4, Title: "t", Detail: "d", Severity: sev,
			Tech: "httprobe", At: now.Add(time.Duration(i) * time.Minute),
		}); err != nil {
			t.Fatalf("AddFinding: %v", err)
		}
	}
	sev, err := s.FindingsBySeverity()
	if err != nil {
		t.Fatalf("FindingsBySeverity: %v", err)
	}
	got := map[string]int{}
	for _, sc := range sev {
		got[sc.Severity] = sc.Count
	}
	if got["high"] != 2 || got["low"] != 1 || got["critical"] != 1 {
		t.Fatalf("unexpected severity histogram: %+v", got)
	}
	tgt, err := s.FindingsByTarget()
	if err != nil || len(tgt) != 1 || tgt[0].Count != 4 {
		t.Fatalf("FindingsByTarget: %+v err=%v", tgt, err)
	}
	tl, err := s.Timeline()
	if err != nil {
		t.Fatalf("Timeline: %v", err)
	}
	if len(tl) != 4 {
		t.Fatalf("expected 4 minute buckets, got %d", len(tl))
	}
}

func TestAddEvent(t *testing.T) {
	s := mkstore(t)
	if err := s.AddEvent(types.Event{
		At: time.Now().UTC(), AgentID: "A02", Level: 3,
		Kind: "level", Target: "lab.local", Message: "up", Sev: types.SevInfo,
	}); err != nil {
		t.Fatalf("AddEvent: %v", err)
	}
}
