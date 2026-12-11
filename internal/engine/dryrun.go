package engine

// Dry-run (simulation) mode: agents walk the full capability ladder and the
// RoE/approval gates exactly as in a live run, but no plugin actually executes
// network or filesystem commands against the target. Used to validate the
// orchestration, gating and audit trail end-to-end before any real engagement.

import "sync"

var (
	dryMu sync.RWMutex
	dryOn bool
)

// SetDryRun toggles simulation mode globally for the process.
func SetDryRun(on bool) {
	dryMu.Lock()
	dryOn = on
	dryMu.Unlock()
}

// IsDryRun reports whether the engine is currently simulating.
func IsDryRun() bool {
	dryMu.RLock()
	defer dryMu.RUnlock()
	return dryOn
}
