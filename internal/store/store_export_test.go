package store

import (
	"testing"
	"time"

	"redsquad/internal/types"
)

func TestFindingsRoundTrip(t *testing.T) {
	s := mkstore(t)
	f := &types.Finding{ID: "F1", AgentID: "A01", Target: "lab", Level: 4,
		Title: "t", Detail: "d", Severity: types.SevHigh, Tech: "x",
		Evidence: []string{"a", "b"}, At: time.Now().UTC()}
	if err := s.AddFinding(f); err != nil {
		t.Fatalf("AddFinding: %v", err)
	}
	list, err := s.Findings()
	if err != nil {
		t.Fatalf("Findings: %v", err)
	}
	if len(list) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(list))
	}
	got := list[0]
	if got.ID != "F1" || got.Target != "lab" || got.Severity != types.SevHigh {
		t.Fatalf("round trip mismatch: %+v", got)
	}
	if len(got.Evidence) != 2 {
		t.Fatalf("evidence not restored: %+v", got.Evidence)
	}
}
