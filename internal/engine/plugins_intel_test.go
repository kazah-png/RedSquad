package engine

import (
	"context"
	"strings"
	"testing"

	"redsquad/internal/types"
)

func TestThreatIntelIOCHit(t *testing.T) {
	res, err := (&threatintel{level: 1}).Run(context.Background(),
		&types.Target{Addr: "84.32.70.155", Kind: types.KindNetwork}, func(types.Event) {})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if res == nil || res.Severity != types.SevCritical {
		t.Fatalf("expected critical IOC hit, got %v", res)
	}
	if !strings.Contains(res.Detail, "84.32.70.155") {
		t.Fatalf("expected the indicator in detail: %v", res)
	}
}

func TestThreatIntelCleanIP(t *testing.T) {
	res, err := (&threatintel{level: 1}).Run(context.Background(),
		&types.Target{Addr: "10.0.0.5", Kind: types.KindNetwork}, func(types.Event) {})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if res == nil || res.Severity == types.SevCritical {
		t.Fatalf("clean IP must not flag critical: %v", res)
	}
}
