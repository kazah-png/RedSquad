package engine

// Operational + analytical plugins: selfcheck (smoke-test the RoE/engine) and
// chain (correlate independent signals into a synthetic escalation path).

import (
	"context"
	"fmt"
	"strings"

	"redsquad/internal/types"
)

// ---------------------------------------------------------------------------
// selfcheck — smoke test: confirms the target's RoE is valid and reports the
// enforced posture. Cheap, always-supported, useful for verifying a config.
// ---------------------------------------------------------------------------
type selfcheck struct{ level int }

func (p *selfcheck) Name() string                      { return "selfcheck" }
func (p *selfcheck) MinLevel() int                     { return p.level }
func (p *selfcheck) Supported(k types.TargetKind) bool { return true }

func (p *selfcheck) Run(_ context.Context, t *types.Target, ev func(types.Event)) (*Result, error) {
	ev(types.Event{Kind: "scan", Level: p.level, Target: t.Addr, Message: "selfcheck"})
	a := t.Auth
	if !a.Valid() {
		return &Result{Title: "selfcheck: RoE invalid", Detail: "authorization window/owner missing",
			Severity: types.SevLow, Tech: "selfcheck"}, nil
	}
	detail := fmt.Sprintf("owner=%s maxsev=%s persistence=%s scope=%d",
		a.Owner, a.MaxSeverity, boolStr(!a.NoPersistence), len(a.Scope))
	return &Result{Title: "selfcheck: RoE ok", Detail: detail,
		Severity: types.SevInfo, Tech: "selfcheck"}, nil
}

// ---------------------------------------------------------------------------
// chain — correlate independent low/medium signals on a web target into a
// synthetic escalation path and an estimated time-to-exploit.
// ---------------------------------------------------------------------------
type chain struct{ level int }

func (p *chain) Name() string                      { return "chain" }
func (p *chain) MinLevel() int                     { return p.level }
func (p *chain) Supported(k types.TargetKind) bool { return k == types.KindWeb }

// chainProbes are the building blocks we measure.
var chainProbes = []struct {
	path, kw string // if path returns 200 containing kw, the signal is present
	name     string
}{
	{"/.git/HEAD", "ref:", "git-meta"},
	{"/admin", "", "admin-surface"},
	{"/.env", "=", "dotenv"},
	{"/wp-login.php", "", "wp-login"},
	{"/actuator/env", "", "actuator"},
	{"/server-status", "", "apache-status"},
}

func (p *chain) Run(ctx context.Context, t *types.Target, ev func(types.Event)) (*Result, error) {
	ev(types.Event{Kind: "exploit", Level: p.level, Target: t.Addr,
		Message: "chain: correlating on " + t.Addr})
	base := strings.TrimRight(t.Addr, "/")
	var found []string
	for _, pr := range chainProbes {
		if err := ctx.Err(); err != nil {
			break
		}
		body, code := getPath(ctx, base+pr.path)
		if code != 200 {
			continue
		}
		if pr.kw == "" || strings.Contains(body, pr.kw) {
			found = append(found, pr.name)
		}
	}
	if len(found) < 2 {
		return &Result{Title: "chain", Detail: fmt.Sprintf("too few correlated signals (%d) on %s",
			len(found), t.Addr), Severity: types.SevInfo, Tech: "chain"}, nil
	}
	sev := types.SevInfo
	if len(found) >= 4 {
		sev = types.SevHigh
	} else if len(found) >= 2 {
		sev = types.SevMedium
	}
	detail := fmt.Sprintf("escalation chain: %s (signals=%d)", strings.Join(found, " -> "), len(found))
	return &Result{Title: "chain: " + fmt.Sprintf("%d signals", len(found)),
		Detail: detail, Severity: sev, Tech: "chain", Evidence: found}, nil
}

func boolStr(b bool) string {
	if b {
		return "allowed"
	}
	return "off"
}
