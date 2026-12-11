package engine

import (
	"context"
	"testing"
	"time"

	"redsquad/internal/types"
)

func TestCheckAction(t *testing.T) {
	auth := types.Authorization{
		Owner: "sam", Scope: []string{"lab.local", "10.0.0.0/8"},
		Start: time.Now().Add(-time.Minute), End: time.Now().Add(time.Hour),
		MaxSeverity: types.SevHigh, NoPersistence: true,
	}
	if ok, _ := CheckAction("https://lab.local/app", auth); !ok {
		t.Fatalf("in-scope URL refused")
	}
	if ok, _ := CheckAction("10.1.2.3", auth); !ok {
		t.Fatalf("in-scope CIDR refused")
	}
	if ok, reason := CheckAction("https://evil.example.com", auth); ok {
		t.Fatalf("out-of-scope host allowed: %s", reason)
	}
	bad := auth
	bad.End = time.Now().Add(-time.Hour) // expired window
	if ok, _ := CheckAction("https://lab.local/app", bad); ok {
		t.Fatalf("expired authorization allowed")
	}
}

func TestControlGateApproval(t *testing.T) {
	st := NewState()
	c := NewControl(st)
	c.SetApprovals(true, 5)

	// below threshold -> auto allow
	if !c.Gate(context.Background(), "lab.local", 3, "A01") {
		t.Fatalf("sub-threshold gate should auto-allow")
	}
	// at threshold -> blocks as pending until approved
	done := make(chan bool, 1)
	go func() { done <- c.Gate(context.Background(), "lab.local", 6, "A01") }()

	waitPending(t, c, "lab.local@6")
	c.Approve("lab.local@6", "test")
	select {
	case ok := <-done:
		if !ok {
			t.Fatalf("approved gate returned false")
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("approve did not resume the gated agent")
	}
}

func TestControlDenyAndKill(t *testing.T) {
	st := NewState()
	c := NewControl(st)
	c.SetApprovals(true, 5)

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	denied := make(chan bool, 1)
	go func() { denied <- c.Gate(ctx, "lab.local", 5, "A02") }()
	waitPending(t, c, "lab.local@5")
	c.Deny("lab.local@5", "test")
	if <-denied {
		t.Fatalf("denied gate returned true")
	}

	// kill switch aborts a fresh pending wait
	k := NewControl(st)
	k.SetApprovals(true, 5)
	kd := make(chan bool, 1)
	go func() { kd <- k.Gate(ctx, "lab.local", 5, "A03") }()
	waitPending(t, k, "lab.local@5")
	k.Kill("test")
	if !k.IsKilled() {
		t.Fatalf("kill switch not visible after Kill()")
	}
	select {
	case ok := <-kd:
		if ok {
			t.Fatalf("killed gate returned true")
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("kill did not abort the gated agent")
	}
}

func waitPending(t *testing.T, c *Control, key string) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		if len(c.Pending()) > 0 {
			for _, p := range c.Pending() {
				if p.Key == key {
					return
				}
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("gate %s never became pending", key)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TestControlStopEndsEngagement verifies Stop cancels the active engagement
// context WITHOUT tripping the kill-switch root (dashboard/server stay up).
func TestControlStopEndsEngagement(t *testing.T) {
	st := NewState()
	c := NewControl(st)
	ctx, cancel := c.EngagementContext(30 * time.Second)
	defer cancel()
	if ctx.Err() != nil {
		t.Fatalf("engagement ctx should start active")
	}
	c.Stop("test")
	select {
	case <-ctx.Done():
	default:
		t.Fatalf("Stop did not cancel the engagement context")
	}
	if c.IsKilled() {
		t.Fatalf("Stop should not trip the kill switch")
	}
}

// TestDryRunSimulation ensures dry-run toggles without panicking and reports
// simulated (no findings produced because no plugin contacts a target).
func TestDryRunSimulation(t *testing.T) {
	SetDryRun(true)
	defer SetDryRun(false)
	if !IsDryRun() {
		t.Fatalf("dry-run not reported active")
	}
	SetDryRun(false)
	if IsDryRun() {
		t.Fatalf("dry-run still active after disable")
	}
}
