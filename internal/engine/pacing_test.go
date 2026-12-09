package engine

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"redsquad/internal/types"
)

func TestSetPacingProfiles(t *testing.T) {
	p, err := SetPacing("fast", 0)
	if err != nil {
		t.Fatalf("fast: %v", err)
	}
	if p.Base != 8*time.Millisecond || p.Retries != 0 {
		t.Fatalf("fast profile wrong: %+v", p)
	}
	if _, err := SetPacing("nope", 0); err == nil {
		t.Fatal("expected error for unknown profile")
	}
	// restore for other tests
	_, _ = SetPacing("default", 0)
}

func TestNextDelayBounded(t *testing.T) {
	prof, _ := SetPacing("stealth", 0)
	for i := 0; i < 50; i++ {
		d := prof.nextDelay()
		if d < 400*time.Millisecond || d > 400*time.Millisecond+1400*time.Millisecond {
			t.Fatalf("delay out of bounds: %v", d)
		}
	}
}

// flakyPlugin fails the first 'fails' calls, then succeeds.
type flakyPlugin struct {
	fails int
	mu    sync.Mutex
	calls int
}

func (f *flakyPlugin) Name() string                      { return "flaky" }
func (f *flakyPlugin) MinLevel() int                     { return 1 }
func (f *flakyPlugin) Supported(k types.TargetKind) bool { return true }
func (f *flakyPlugin) Run(ctx context.Context, t *types.Target, ev func(types.Event)) (*Result, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.calls <= f.fails {
		return nil, errors.New("boom")
	}
	return &Result{Title: "ok", Severity: types.SevInfo, Tech: "flaky"}, nil
}

func TestRunWithRetrySuccess(t *testing.T) {
	_, _ = SetPacing("default", 0)
	prof := ActiveProfile() // Retries=2
	fp := &flakyPlugin{fails: 2}
	res, err := runWithRetry(context.Background(), fp,
		&types.Target{Kind: types.KindWeb}, func(types.Event) {}, prof)
	if err != nil || res == nil {
		t.Fatalf("expected retry success, got err=%v res=%v", err, res)
	}
}

func TestRunWithRetryExhausted(t *testing.T) {
	prof, _ := SetPacing("fast", 0) // Retries=0
	fp := &flakyPlugin{fails: 1}
	_, err := runWithRetry(context.Background(), fp,
		&types.Target{Kind: types.KindWeb}, func(types.Event) {}, prof)
	if err == nil {
		t.Fatal("expected error when retries exhausted")
	}
	_, _ = SetPacing("default", 0)
}
