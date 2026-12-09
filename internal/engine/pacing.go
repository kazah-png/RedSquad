package engine

// Operational pacing + retry controls. Lets an operator trade stealth vs
// speed per campaign: fast (loud but quick), default, or stealth (slow, jittery).
// Shared engine-wide via SetPacing so every agent follows the active profile.

import (
	"context"
	"math/rand"
	"sync"
	"time"

	"redsquad/internal/types"
)

// Profile is one pacing/retry configuration.
type Profile struct {
	Name      string        // preset id
	Base      time.Duration // per-level base delay
	MaxJitter time.Duration // random jitter ceiling
	Retries   int           // plugin retries on transient (nil, err)
	Backoff   time.Duration // initial retry backoff (doubles per attempt)
}

var knownProfiles = map[string]Profile{
	"default": {Name: "default", Base: 150 * time.Millisecond, MaxJitter: 127 * time.Millisecond,
		Retries: 2, Backoff: 300 * time.Millisecond},
	"fast": {Name: "fast", Base: 8 * time.Millisecond, MaxJitter: 12 * time.Millisecond,
		Retries: 0, Backoff: 0},
	"stealth": {Name: "stealth", Base: 400 * time.Millisecond, MaxJitter: 1400 * time.Millisecond,
		Retries: 3, Backoff: 500 * time.Millisecond},
}

// ProfileNames returns the available preset ids (sorted).
func ProfileNames() []string {
	names := make([]string, 0, len(knownProfiles))
	for n := range knownProfiles {
		names = append(names, n)
	}
	sortStrings(names)
	return names
}

func sortStrings(s []string) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
}

var (
	profileMu sync.RWMutex
	active    = knownProfiles["default"]
)

// SetPacing selects a preset and layers an extra fixed delay on top.
func SetPacing(name string, extra time.Duration) (Profile, error) {
	p, ok := knownProfiles[name]
	if !ok {
		return Profile{}, errUnknownProfile
	}
	p.Base += extra
	profileMu.Lock()
	active = p
	profileMu.Unlock()
	return p, nil
}

// ActiveProfile returns the current pacing profile.
func ActiveProfile() Profile {
	profileMu.RLock()
	defer profileMu.RUnlock()
	return active
}

var errUnknownProfile = &profileError{msg: "unknown pacing profile (default|fast|stealth)"}

type profileError struct{ msg string }

func (e *profileError) Error() string { return e.msg }

// nextDelay returns base + jitter in [0, MaxJitter].
func (p Profile) nextDelay() time.Duration {
	p.Base += time.Duration(rand.Int63n(int64(p.MaxJitter + 1)))
	return p.Base
}

// runWithRetry invokes a plugin, retrying transient (nil, err) results with
// exponential backoff up to the profile's retry budget.
func runWithRetry(ctx context.Context, p Plugin, t *types.Target,
	ev func(types.Event), prof Profile) (*Result, error) {
	var lastErr error
	for attempt := 0; attempt <= prof.Retries; attempt++ {
		if attempt > 0 {
			wait := prof.Backoff << uint(attempt-1) // doubles each retry
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(wait):
			}
		}
		res, err := p.Run(ctx, t, ev)
		if err != nil {
			lastErr = err
			continue
		}
		return res, nil
	}
	return nil, lastErr
}
